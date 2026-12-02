"""本机回环通道 / 中心单跳代理的集成单测（标准库，起本地假服务，不联网、不写真实用户目录）。

跑法：
    cd skill/lan-lib-search
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import http.server
import importlib.util
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "query.py"
_spec = importlib.util.spec_from_file_location("lanlib_query2", _SCRIPT)
q = importlib.util.module_from_spec(_spec)
sys.modules["lanlib_query2"] = q
_spec.loader.exec_module(q)  # type: ignore[union-attr]


class FakeService:
    """极小的本地 HTTP 服务：按路径返回预置 JSON，并记录 (路径, 请求头)。"""

    def __init__(self, routes: dict[str, dict], port: int = 0):
        self.routes = routes
        self.requests: list[tuple[str, dict]] = []
        routes_ = self.routes
        requests_ = self.requests

        class Handler(http.server.BaseHTTPRequestHandler):
            def _handle(self):  # noqa: ANN001
                # 头名统一小写：HTTP 头本就不区分大小写
                requests_.append((self.path, {k.lower(): v for k, v in self.headers.items()}))
                path = self.path.split("?", 1)[0]
                body = routes_.get(path)
                self.send_response(200 if body is not None else 404)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(body if body is not None else {"error": "not found"}).encode("utf-8"))

            def do_GET(self):  # noqa: N802
                self._handle()

            def do_POST(self):  # noqa: N802
                self._handle()

            def log_message(self, *a):  # 静默
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", port), Handler)
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        # serve_forever + shutdown() 是干净收尾方式；handle_request 循环在 server_close 之后
        # 会在 selectors 里抛 "Invalid file descriptor"（刷屏且掩盖真实失败）
        self.server.serve_forever(poll_interval=0.05)

    def close(self):
        try:
            self.server.shutdown()
        except Exception:  # noqa: BLE001
            pass
        try:
            self.server.server_close()
        except OSError:
            pass

    def urls(self) -> str:
        return " ".join(p for p, _ in self.requests)


class _TempHome(unittest.TestCase):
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


class LocalChannelTests(_TempHome):
    def _fake_local(self, routes: dict[str, dict]) -> FakeService:
        # v1.3.1 P1-5b：local_available 现在会对回环 /api/health 做无令牌探活，
        # 假本机服务必须能应答它（service="landoc"），否则通道会正确地回退 hub
        routes.setdefault("/api/health", {"status": "online", "service": "landoc", "pid": os.getpid()})
        svc = FakeService(routes)
        self.addCleanup(svc.close)
        (self.landoc / "node_identity.json").write_text(
            json.dumps({"DeviceId": "dev", "LocalAdminToken": "tok-local"}), encoding="utf-8")
        (self.landoc / "workspace.json").write_text(
            json.dumps({"port": svc.port, "ownerName": "张三"}), encoding="utf-8")
        return svc

    def test_search_uses_local_federated_endpoint_and_marks_own_library(self):
        svc = self._fake_local({
            "/api/v2/federated/search": {
                "results": [
                    {"libOwner": "张三", "libName": "我的库", "libKey": "127.0.0.1:8766", "isSelf": True,
                     "title": "我的报告", "path": "项目/我的报告.md", "rawPath": "项目/我的报告.md",
                     "docRef": "aaaaaaaaaaaaaaaa", "ext": "md", "snippet": "水安全", "rawScore": -1.0, "tableCount": 1},
                    {"libOwner": "李四", "libName": "李四的库", "libKey": "10.0.0.11:8766", "isSelf": False,
                     "title": "同事报告", "path": "报告.md", "docRef": "bbbbbbbbbbbbbbbb",
                     "ext": "md", "snippet": "水安全", "rawScore": -0.5, "tableCount": 0},
                ],
                "libraries": [{"ownerName": "张三", "libName": "我的库", "docCount": 10, "online": True}],
            },
            "/api/v2/admin/dashboard": {"libraries": [
                {"profile": {"id": "kb1", "name": "我的库", "scope": "Department"}, "progress": {"visibleDocs": 10}}]},
        })
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            code = q.cmd_search(q.build_parser().parse_args(["search", "水安全"]))
        self.assertEqual(0, code)
        self.assertIn("/api/v2/federated/search", svc.urls())
        out = buf.getvalue()
        self.assertIn("=== 我的知识库 ===", out)
        self.assertIn("=== 同事共享知识库 ===", out)
        self.assertIn("项目/我的报告.md", out)                  # 自己的库：完整相对路径
        self.assertIn("doc_ref：bbbbbbbbbbbbbbbb", out)         # 同事库：句柄
        # 请求都带本机管理令牌 → 证明走的是 _local_get_json 通道
        self.assertTrue(any(h.get(q.ADMIN_TOKEN_HEADER.lower()) == "tok-local" for _, h in svc.requests))

    def test_scope_self_hits_local_search_and_never_federated(self):
        # v1.3.1 P1-4 语义修正：--scope self 只打本机 /api/search（查询词绝不向同事库广播），
        # 原语义是走 /api/v2/federated/search 广播全院再在客户端丢掉同事结果——已修正
        svc = self._fake_local({
            "/api/search": {"results": [
                {"lib_name": "我的库", "lib_id": "kb1", "title": "我的报告",
                 "path": "项目/我的报告.md", "raw_path": "项目/我的报告.md",
                 "doc_ref": "aaaaaaaaaaaaaaaa", "ext": "md", "snippet": "水安全",
                 "score": -1.0, "is_self": True}]},
            "/api/v2/admin/dashboard": {"libraries": [
                {"profile": {"id": "kb1", "name": "我的库", "scope": "Department"}, "progress": {"visibleDocs": 10}}]},
        })
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            q.cmd_search(q.build_parser().parse_args(["search", "水安全", "--scope", "self"]))
        out = buf.getvalue()
        self.assertIn("我的报告", out)
        self.assertNotIn("同事报告", out)
        self.assertIn("/api/search", svc.urls())
        self.assertNotIn("/api/v2/federated/search", svc.urls())

    def test_dir_filter_goes_through_local_plain_search(self):
        svc = self._fake_local({
            "/api/search": {"path_mode": "full", "results": [
                {"path": "2026年项目/报告.md", "raw_path": "2026年项目/报告.md", "doc_ref": "dddddddddddddddd",
                 "title": "报告", "ext": "md", "snippet": "水安全", "score": -1.0, "is_self": True}]},
            "/api/v2/admin/dashboard": {"libraries": [
                {"profile": {"id": "kb1", "name": "我的库", "scope": "LocalOnly"}, "progress": {"visibleDocs": 3}}]},
        })
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            q.cmd_search(q.build_parser().parse_args(["search", "水安全", "--dir", "2026年项目"]))
        self.assertIn("/api/search", svc.urls())
        self.assertIn("2026%E5%B9%B4%E9%A1%B9%E7%9B%AE", svc.urls())
        self.assertIn("2026年项目/报告.md", buf.getvalue())

    def test_tables_on_own_library_uses_local_federated_tables(self):
        svc = self._fake_local({
            "/api/v2/federated/tables": {"path": "项目/我的报告.md", "count": 1,
                                         "tables": [{"index": 1, "kind": "gfm", "context": "特征水位",
                                                     "markdown": "| 站点 | 水位 |"}]},
            "/api/v2/admin/dashboard": {"libraries": [
                {"profile": {"id": "kb1", "name": "我的库", "scope": "Department"}, "progress": {"visibleDocs": 10}}]},
        })
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            code = q.cmd_tables(q.build_parser().parse_args(["tables", "--path", "项目/我的报告.md"]))
        self.assertEqual(0, code)
        self.assertIn("/api/v2/federated/tables", svc.urls())
        self.assertIn("星子" if "星子" in buf.getvalue() else "特征水位", buf.getvalue())


class HubChannelTests(_TempHome):
    def setUp(self):
        super().setUp()
        q._PLAIN_HTTP_WARNED.append(True)   # 测的是通道逻辑，不是明文 HTTP 告警

    def _fake_hub(self, routes: dict[str, dict]) -> FakeService:
        svc = FakeService(routes)
        self.addCleanup(svc.close)
        os.environ["LANLIB_REGISTRY"] = f"http://127.0.0.1:{svc.port}"
        q.save_config_patch({"registry": f"http://127.0.0.1:{svc.port}"})
        return svc

    def test_hub_channel_search_returns_owner_and_file_name_only(self):
        svc = self._fake_hub({
            "/api/v2/hub/skill/whoami": {"ok": True, "username": "张三", "department": "示例所", "authMode": "StaticIp"},
            "/api/v2/hub/skill/libs": {"ok": True, "libraries": [
                {"lib_key": "lib-aaaaaaaaaaaa", "name": "李四", "lib_name": "李四的库", "doc_count": 5,
                 "online": True, "age_seconds": 3}]},
            "/api/v2/hub/skill/search": {"ok": True, "count": 1, "results": [
                {"lib_key": "lib-aaaaaaaaaaaa", "lib_owner": "李四", "lib_name": "李四的库",
                 "doc_ref": "eeeeeeeeeeeeeeee", "file": "报告.md", "title": "同事报告",
                 "ext": "md", "snippet": "水安全", "table_count": 1}]},
        })
        self.assertEqual("hub", q.choose_channel())
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            code = q.cmd_search(q.build_parser().parse_args(["search", "水安全"]))
        self.assertEqual(0, code)
        out = buf.getvalue()
        self.assertIn("李四", out)
        self.assertIn("报告.md", out)
        self.assertIn("doc_ref：eeeeeeeeeeeeeeee", out)
        # 中心代理请求只带只读令牌头，绝不带本机管理令牌
        self.assertTrue(all(q.ADMIN_TOKEN_HEADER.lower() not in h for _, h in svc.requests))

    def test_hub_tables_uses_doc_ref(self):
        svc = self._fake_hub({
            "/api/v2/hub/skill/whoami": {"ok": True, "username": "张三", "authMode": "StaticIp"},
            "/api/v2/hub/skill/libs": {"ok": True, "libraries": [
                {"lib_key": "lib-aaaaaaaaaaaa", "name": "李四", "lib_name": "李四的库", "online": True}]},
            "/api/v2/hub/skill/tables": {"ok": True, "lib_key": "lib-aaaaaaaaaaaa", "lib_owner": "李四",
                                         "doc_ref": "eeeeeeeeeeeeeeee", "file": "报告.md", "count": 1,
                                         "tables": [{"index": 1, "context": "特征水位", "markdown": "| a | b |"}]},
        })
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            code = q.cmd_tables(q.build_parser().parse_args(["tables", "--lib", "李四", "--doc", "eeeeeeeeeeeeeeee"]))
        self.assertEqual(0, code)
        self.assertIn("doc_ref=eeeeeeeeeeeeeeee", svc.urls())
        self.assertIn("特征水位", buf.getvalue())

    def test_bind_stores_token_and_whoami_reports_it(self):
        svc = self._fake_hub({
            "/api/v2/hub/skill/whoami": {"ok": True, "username": "张三", "department": "示例所",
                                         "authMode": "SkillToken"},
            "/api/v2/hub/skill/bind": {"ok": True, "username": "张三", "department": "示例所",
                                       "skillToken": "f" * 64, "authMode": "SkillToken"},
        })
        with mock.patch.object(q, "_dpapi_protect", lambda text: None):
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                code = q.cmd_bind(q.build_parser().parse_args(["bind", "--name", "张三", "--code", "123456"]))
        self.assertEqual(0, code)
        self.assertEqual("f" * 64, q.load_skill_token()["token"])
        self.assertIn("已绑定", buf.getvalue())

        buf2 = io.StringIO()
        with mock.patch("sys.stdout", buf2):
            q.cmd_whoami(q.build_parser().parse_args(["whoami"]))
        self.assertIn("Skill 只读凭据：已保存", buf2.getvalue())
        self.assertTrue(any(h.get(q.SKILL_TOKEN_HEADER.lower()) == "f" * 64 for _, h in svc.requests))

    def test_bind_rejects_non_six_digit_code_before_any_request(self):
        with mock.patch("sys.stderr", io.StringIO()) as err:
            code = q.cmd_bind(q.build_parser().parse_args(["bind", "--name", "张三", "--code", "12ab56"]))
        self.assertEqual(2, code)
        self.assertIn("6 位数字", err.getvalue())


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
