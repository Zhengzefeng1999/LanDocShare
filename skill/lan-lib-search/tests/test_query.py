"""lan-lib-search 的纯 Python 单测（标准库 unittest，不联网、不写真实 %LOCALAPPDATA%）。

跑法：
    cd skill/lan-lib-search
    python -m unittest discover -s tests -v

覆盖第二批的关键契约：
- P1-13：所有 opener 都挂 ProxyHandler({})，系统代理（Clash）劫持不到回环/内网请求；
- P1-6：X-LanDoc-Admin 只发给「本机 .landoc-ready / workspace.json 确认的 127.0.0.1:<port>」，
  外部条目即便伪造 local:true 也拿不到令牌；
- 本机回环端口优先读 .landoc-ready 的 localPort；
- 「先自己、后同事」分组、--scope/--dir 语义、tables --doc；
- 中心单跳代理 + bind 落盘/加密读取；
- 终端转义序列清洗。
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "query.py"
_spec = importlib.util.spec_from_file_location("lanlib_query", _SCRIPT)
q = importlib.util.module_from_spec(_spec)
sys.modules["lanlib_query"] = q
_spec.loader.exec_module(q)  # type: ignore[union-attr]


class _TempHome(unittest.TestCase):
    """每个用例一个临时 LANLIB_HOME / LANDOC_HOME，绝不碰真实用户目录。"""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.lanlib = self.root / "lanlib"
        self.landoc = self.root / "landoc"
        self.lanlib.mkdir()
        self.landoc.mkdir()
        self._env = mock.patch.dict(os.environ, {
            "LANLIB_HOME": str(self.lanlib),
            "LANDOC_HOME": str(self.landoc),
            "LANLIB_NO_LOCAL": "",
            "LANDOC_SHARE_NO_LOCAL": "",
        }, clear=False)
        self._env.start()

    def tearDown(self) -> None:
        self._env.stop()
        self._tmp.cleanup()


# ---------------------------------------------------------------- P1-13：代理绕过


class ProxyBypassTests(_TempHome):
    """P1-13：系统代理（Clash 等）绝不能劫持回环/内网请求，也不能看到令牌。"""

    def _serve_once(self) -> tuple[int, list[str]]:
        """起一个只答一次的本地 HTTP 服务，返回 (端口, 收到的请求行)。"""
        import http.server
        import threading

        seen: list[str] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):                              # noqa: N802
                seen.append(self.path + "|" + str(self.headers.get("X-LanDoc-Admin") or ""))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

            def log_message(self, *a):                     # 静默
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.handle_request, daemon=True).start()
        return server.server_address[1], seen

    def test_loopback_request_still_goes_direct_when_system_proxy_is_set(self):
        port, seen = self._serve_once()
        # 把系统代理指到一个必然连不上的地址：只要请求还成功，就说明没有走代理
        with mock.patch.dict(os.environ, {
            "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1",
            "http_proxy": "http://127.0.0.1:1", "https_proxy": "http://127.0.0.1:1",
        }, clear=False):
            payload = q._get_json(f"http://127.0.0.1:{port}/api/health", timeout=15.0,
                                  headers={q.ADMIN_TOKEN_HEADER: "tok-xyz"})
        self.assertTrue(payload["ok"])
        self.assertEqual(1, len(seen))
        self.assertTrue(seen[0].startswith("/api/health"))
        self.assertTrue(seen[0].endswith("|tok-xyz"))     # 直连：服务端直接收到了令牌

    def test_opener_declares_an_empty_proxy_mapping(self):
        # 显式传 {} 的 ProxyHandler 就不会读环境变量里的代理（有代理时这里会是 {"http": "..."}）
        handler = urllib.request.ProxyHandler({})
        self.assertEqual({}, handler.proxies)

    def test_helpers_build_openers_with_explicit_proxy_handler(self):
        captured = []
        real = urllib.request.build_opener

        def spy(*handlers):
            captured.append(handlers)
            return real(*handlers)

        with mock.patch.object(urllib.request, "build_opener", spy):
            q._make_opener()
            q._make_opener(object())
        flat = [h for group in captured for h in group]
        self.assertTrue(any(isinstance(h, urllib.request.ProxyHandler) and h.proxies == {} for h in flat))


# ---------------------------------------------------------------- P1-6：令牌隔离


class AdminTokenIsolationTests(_TempHome):
    def _write_local_identity(self, port: int, token: str = "secret-local-token") -> None:
        (self.landoc / "node_identity.json").write_text(
            json.dumps({"DeviceId": "dev-1", "LocalAdminToken": token}), encoding="utf-8")
        (self.landoc / "workspace.json").write_text(json.dumps({"port": port, "ownerName": "张三"}), encoding="utf-8")

    def test_local_node_prefers_landoc_ready_local_port(self):
        self._write_local_identity(8766)
        (self.landoc / ".landoc-ready").write_text(
            json.dumps({"version": "1.2.36", "localPort": 8799, "url": "https://10.0.0.10:8766/"}), encoding="utf-8")
        node = q.local_node()
        self.assertEqual(8799, node["port"])          # HTTPS 共享时回环端口会顺延，必须用 localPort
        self.assertEqual("secret-local-token", node["token"])

    def test_local_node_falls_back_to_workspace_port(self):
        self._write_local_identity(8766)
        node = q.local_node()
        self.assertEqual(8766, node["port"])

    def test_local_node_is_empty_without_identity(self):
        (self.landoc / "workspace.json").write_text(json.dumps({"port": 8766}), encoding="utf-8")
        self.assertEqual({}, q.local_node())
        self.assertFalse(q.local_available())

    def test_local_get_json_only_hits_the_local_port_with_the_token(self):
        self._write_local_identity(8766, "tok-abc")
        seen = {}

        def fake_get_json(url, timeout=q.TIMEOUT, headers=None):
            seen["url"] = url
            seen["headers"] = headers or {}
            return {"ok": True}

        with mock.patch.object(q, "_get_json", fake_get_json):
            out = q._local_get_json("/api/v2/admin/dashboard")
        self.assertTrue(out["ok"])
        self.assertTrue(seen["url"].startswith("http://127.0.0.1:8766/"))
        self.assertEqual("tok-abc", seen["headers"][q.ADMIN_TOKEN_HEADER])

        # with_admin=False（探活/清单这类只读）绝不带令牌
        with mock.patch.object(q, "_get_json", fake_get_json):
            q._local_get_json("/api/v2/federated/libraries", with_admin=False)
        self.assertNotIn(q.ADMIN_TOKEN_HEADER, seen["headers"])

    def test_local_get_json_refuses_when_there_is_no_local_node(self):
        with self.assertRaises(OSError):
            q._local_get_json("/api/v2/admin/dashboard")

    def test_external_entry_with_local_true_never_receives_the_admin_token(self):
        self._write_local_identity(8766, "tok-abc")
        seen = {}

        def fake_get_json(url, timeout=q.TIMEOUT, headers=None):
            seen["url"] = url
            seen["headers"] = headers or {}
            return {"results": []}

        # 中心/缓存里被污染的条目：url 指向别处、local 标成 true
        evil = {"name": "同事甲", "lib_name": "资料库", "url": "http://10.0.0.99:8766/", "local": True}
        with mock.patch.object(q, "_get_json", fake_get_json):
            result = q.search_one(evil, "马斯京根", name="张三")
        self.assertTrue(result["ok"])
        self.assertNotIn(q.ADMIN_TOKEN_HEADER, seen["headers"])     # P1-6 的核心断言
        self.assertTrue(seen["url"].startswith("http://10.0.0.99:8766/"))

    def test_health_probe_rejects_non_intranet_or_non_http_urls(self):
        self.assertTrue(q._library_url_problem("file:///C:/Windows/win.ini"))
        self.assertTrue(q._library_url_problem("http://evil.example/x"))
        self.assertTrue(q._library_url_problem("https://8.8.8.8/"))
        self.assertEqual("", q._library_url_problem("http://10.0.0.10:8766/"))
        self.assertEqual("", q._library_url_problem("http://127.0.0.1:8766/"))
        with mock.patch.object(q, "_get_json", lambda *a, **k: self.fail("不该发起请求")):
            self.assertFalse(q._health_ok("http://evil.example/api/health"))


# ---------------------------------------------------------------- 合并与分组


class MergeAndGroupTests(_TempHome):
    def _rows(self):
        return [
            {"lib": {"name": "张三", "local": True}, "ok": True, "error": "", "elapsed_ms": 1,
             "results": [{"title": "我的报告", "path": "项目/我的报告.md", "raw_path": "项目/我的报告.md",
                          "doc_ref": "aaaaaaaaaaaaaaaa", "ext": "md", "snippet": "水安全", "score": -1.0,
                          "is_self": True}]},
            {"lib": {"name": "李四", "local": False}, "ok": True, "error": "", "elapsed_ms": 1,
             "results": [{"title": "同事报告", "path": "报告.md", "doc_ref": "bbbbbbbbbbbbbbbb",
                          "ext": "md", "snippet": "水安全", "score": -2.0}]},
        ]

    def test_group_self_first_puts_my_library_before_colleagues(self):
        merged = q.merge(self._rows(), self_name="张三", group_self_first=True)
        self.assertEqual("我的报告", merged[0]["title"])
        self.assertTrue(merged[0]["is_self"])

    def test_merge_keeps_doc_ref_for_follow_up_table_fetch(self):
        merged = q.merge(self._rows(), self_name="张三", group_self_first=True)
        refs = {row["title"]: row["doc_ref"] for row in merged}
        self.assertEqual("aaaaaaaaaaaaaaaa", refs["我的报告"])
        self.assertEqual("bbbbbbbbbbbbbbbb", refs["同事报告"])

    def test_print_results_splits_into_two_sections_and_hides_colleague_paths(self):
        merged = q.merge(self._rows(), self_name="张三", group_self_first=True)
        libs = [{"name": "张三", "local": True, "online": True}, {"name": "李四", "online": True}]
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            q.print_results("水安全", merged, self._rows(), libs)
        out = buf.getvalue()
        self.assertIn("=== 我的知识库 ===", out)
        self.assertIn("=== 同事共享知识库 ===", out)
        self.assertIn("项目/我的报告.md", out)                    # 自己的库看得到路径
        self.assertIn("doc_ref：bbbbbbbbbbbbbbbb", out)           # 同事库给句柄
        self.assertLess(out.index("=== 我的知识库 ==="), out.index("=== 同事共享知识库 ==="))

    def test_escape_sequences_are_stripped_from_untrusted_fields(self):
        merged = q.merge([{
            "lib": {"name": "李四", "local": False}, "ok": True, "error": "", "elapsed_ms": 1,
            "results": [{
                "title": "标题\x1b[31m红\x1b[0m",
                "path": "报告\x1b]8;;http://evil\x07链接\x1b]8;;\x07.md",
                "doc_ref": "cccccccccccccccc", "ext": "md",
                "snippet": "片段\x1b[2J\x1b[1;1H", "score": -1.0,
            }],
        }], self_name="", group_self_first=True)
        libs = [{"name": "李四", "online": True}]
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            q.print_results("x", merged, [], libs)
        out = buf.getvalue()
        self.assertNotIn("\x1b", out)          # 任何 ESC 序列都不许原样打到终端


# ---------------------------------------------------------------- 通道选择


class ChannelSelectionTests(_TempHome):
    def _write_local_identity(self) -> None:
        (self.landoc / "node_identity.json").write_text(
            json.dumps({"DeviceId": "dev", "LocalAdminToken": "tok"}), encoding="utf-8")
        (self.landoc / "workspace.json").write_text(json.dumps({"port": 8766, "ownerName": "张三"}), encoding="utf-8")

    def test_local_channel_wins_when_lanocshare_is_running(self):
        self._write_local_identity()
        # v1.3.1 P1-5b：local_available 现在还会探活回环 /api/health（原来只看文件）。
        # 这里只测通道优先级，把探活 mock 成通过；探活本身由 test_v131_fixes.py 专测。
        # （不 mock 的话会撞上本机真实桌面端：端口 8766 恰好是生产服务的端口）
        with mock.patch.object(q, "local_available", lambda *a, **k: True), \
                mock.patch.object(q, "skill_whoami", lambda: {"ok": True}):
            self.assertEqual("local", q.choose_channel())

    def test_hub_channel_when_cental_recognises_the_caller(self):
        with mock.patch.object(q, "skill_whoami", lambda: {"ok": True, "authMode": "StaticIp"}):
            self.assertEqual("hub", q.choose_channel())

    def test_explicit_auth_rejection_never_falls_back_to_legacy(self):
        with mock.patch.object(q, "skill_whoami", lambda: {"ok": False, "_status": 401}), \
                mock.patch.object(q, "fetch_libraries", lambda name="": ([{"name": "李四", "url": "http://10.0.0.11:8766/"}], "registry")):
            self.assertEqual("hub", q.choose_channel())

    def test_hub_channel_when_nobody_recognises_me_and_no_legacy_libraries(self):
        with mock.patch.object(q, "skill_whoami", lambda: {"ok": False, "_status": 401}), \
                mock.patch.object(q, "fetch_libraries", lambda name="": ([], "none")):
            self.assertEqual("hub", q.choose_channel())


# ---------------------------------------------------------------- 只读凭据持久化


class SkillTokenStorageTests(_TempHome):
    def test_token_round_trips(self):
        with mock.patch.object(q, "_dpapi_protect", lambda text: None):
            path = q.save_skill_token("a" * 64, "张三", "示例所")
        self.assertTrue(path.exists())
        loaded = q.load_skill_token()
        self.assertEqual("a" * 64, loaded["token"])
        self.assertEqual("张三", loaded["username"])

    def test_plaintext_token_is_not_written_when_dpapi_works(self):
        with mock.patch.object(q, "_dpapi_protect", lambda text: "CIPHERTEXT"):
            q.save_skill_token("b" * 64, "张三", "")
        raw = (self.lanlib / q._SKILL_TOKEN_FILE).read_text(encoding="utf-8")
        self.assertNotIn("b" * 64, raw)          # 明文不落盘
        self.assertIn("CIPHERTEXT", raw)

        with mock.patch.object(q, "_dpapi_unprotect", lambda b64: json.dumps({"token": "b" * 64})):
            self.assertEqual("b" * 64, q.load_skill_token()["token"])

    def test_missing_token_file_yields_empty_dict(self):
        self.assertEqual({}, q.load_skill_token())
        (self.lanlib / q._SKILL_TOKEN_FILE).write_text("{not json", encoding="utf-8")
        self.assertEqual({}, q.load_skill_token())

    def test_skill_headers_only_carry_the_readonly_token(self):
        q.save_skill_token("c" * 64, "张三", "")
        headers = q._skill_headers()
        self.assertEqual("c" * 64, headers[q.SKILL_TOKEN_HEADER])
        self.assertNotIn(q.ADMIN_TOKEN_HEADER, headers)

    def test_config_patch_writes_only_the_given_keys(self):
        path = q.save_config_patch({"registry": "https://10.0.0.10:8769"})
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual("https://10.0.0.10:8769", data["registry"])
        q.save_config_patch({"hub_cert_sha256": "abc"})
        data = json.loads((self.lanlib / "config.json").read_text(encoding="utf-8"))
        self.assertEqual("https://10.0.0.10:8769", data["registry"])   # 不被覆盖
        self.assertEqual("abc", data["hub_cert_sha256"])


# ---------------------------------------------------------------- CLI 契约


class ParserTests(unittest.TestCase):
    def test_search_accepts_scope_dir_and_doc_style_flags(self):
        args = q.build_parser().parse_args(["search", "马斯京根", "--scope", "self", "--dir", "2026年项目"])
        self.assertEqual("self", args.scope)
        self.assertEqual("2026年项目", args.dir)

    def test_tables_accepts_doc_ref(self):
        args = q.build_parser().parse_args(["tables", "--lib", "张三", "--doc", "0123456789abcdef"])
        self.assertEqual("0123456789abcdef", args.doc)

    def test_bind_requires_name_and_code_flags(self):
        args = q.build_parser().parse_args(["bind", "--name", "张三", "--code", "123456"])
        self.assertEqual("张三", args.name)
        self.assertEqual("123456", args.code)

    def test_dir_with_others_scope_is_rejected(self):
        with mock.patch.object(q, "choose_channel", lambda prefer="auto", **kwargs: "local"), \
                mock.patch("sys.stderr", io.StringIO()):
            code = q.cmd_search(q.build_parser().parse_args(["search", "x", "--scope", "others", "--dir", "a"]))
        self.assertEqual(2, code)


if __name__ == "__main__":   # pragma: no cover
    unittest.main()
