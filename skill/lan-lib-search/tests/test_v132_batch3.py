"""v1.3.2 第三批（院内反馈 #5 / #2）的 Skill 单测。

覆盖：
  · `--scope` 新增 department：本机通道调 `/api/v2/federated/search?scope=department`，
    并把本机私库排除在本机库清单之外的口径由服务端负责（这里验证参数真的传下去了）；
  · 纯 Skill（中心代理）通道：按服务端验真返回的 `is_self` 正确分入
    「=== 我的知识库 ===」/「=== 同事共享知识库 ===」；
  · `--scope others` 严格排除 `is_self == true` 的行（即使服务端把它们返回了）；
  · `--scope all / department / self / others` 四个取值都能被 argparse 接受；
  · `--field all|title` 会透传到本机 `/api/v2/federated/search` 与 `/api/search`；
  · `SKILL_VERSION` 存在且 whoami 会打印它（v3.3 起首行还带「与中心对比」的状态说明）。

跑法：
    python -m unittest discover -s skill/lan-lib-search/tests -v

不联网（所有 HTTP 都打 127.0.0.1 随机高位端口的本地假服务）、不写真实
%LOCALAPPDATA%（LANLIB_HOME / LANDOC_HOME 指向临时目录），绝不碰本机正在运行的
桌面端，也绝不监听/连接 8767、8768。
"""

from __future__ import annotations

import http.server
import importlib.util
import io
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "query.py"
_spec = importlib.util.spec_from_file_location("lanlib_query_v132b3", _SCRIPT)
q = importlib.util.module_from_spec(_spec)
sys.modules["lanlib_query_v132b3"] = q
_spec.loader.exec_module(q)  # type: ignore[union-attr]


def _unused_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class FakeService:
    """极小的本地 HTTP 服务：按路径返回预置 JSON，并记录完整请求行（含查询串）。"""

    def __init__(self, routes: dict | None = None):
        self.routes = dict(routes or {})
        self.requests: list[str] = []
        routes_, requests_ = self.routes, self.requests

        class Handler(http.server.BaseHTTPRequestHandler):
            def _handle(self):  # noqa: ANN001
                requests_.append(self.path)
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

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def close(self):
        try:
            self.server.shutdown()
        except Exception:  # noqa: BLE001
            pass
        try:
            self.server.server_close()
        except OSError:
            pass

    def query_of(self, path_prefix: str) -> dict:
        """取第一条命中该前缀的请求的查询参数。"""
        for raw in self.requests:
            path, _, query = raw.partition("?")
            if path == path_prefix:
                return dict(urllib.parse.parse_qsl(query, keep_blank_values=True))
        return {}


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
            "LANLIB_REGISTRY": "",
        }, clear=False)
        self._env.start()

    def tearDown(self) -> None:
        self._env.stop()
        self._tmp.cleanup()

    def _service(self, routes: dict, whoami_username="张三") -> FakeService:
        q._PLAIN_HTTP_WARNED.append(True)
        routes = {"/api/v2/hub/skill/whoami": {"ok": True, "username": whoami_username, "authMode": "StaticIp"},
                  **routes}
        svc = FakeService(routes)
        self.addCleanup(svc.close)
        p = mock.patch.dict(os.environ, {"LANLIB_REGISTRY": f"http://127.0.0.1:{svc.port}"})
        p.start()
        self.addCleanup(p.stop)
        return svc


# ---------------------------------------------------------------- SKILL_VERSION


class SkillVersionTests(unittest.TestCase):
    def test_version_is_3_4(self):
        # v3.4（v1.3.7 第二批）：分库明细 shared_libraries 展开 + 分库篇数/缩进行输出
        self.assertEqual("3.4", q.SKILL_VERSION)
        self.assertEqual("3.4", q.skill_release_status(None)["local_version"])

    def test_whoami_prints_skill_version(self):
        # v3.3：首行改为「lan-lib-search Skill v<本机>（<与中心对比的状态说明>）」。
        # 这里关掉版本检查（不联网、不读真实数据目录），状态说明固定为「版本检查已关闭」；
        # 四种对比状态与查不到的原因见 test_v133_skill_version.WhoamiVersionLineTests。
        out = io.StringIO()
        with mock.patch.object(q, "personal_name", return_value="张三"), \
             mock.patch.object(q, "local_available", return_value=False), \
             mock.patch.object(q, "_local_installed", return_value=False), \
             mock.patch.object(q, "load_skill_token", return_value={}), \
             mock.patch.object(q, "skill_whoami", return_value={"ok": True, "username": "张三", "authMode": "StaticIp"}), \
             mock.patch.object(q, "fetch_skill_release", return_value={"status": "unsupported"}) as fetch, \
             mock.patch.dict(os.environ, {"LANLIB_NO_VERSION_CHECK": "1"}), \
             mock.patch("sys.stdout", out):
            q.cmd_whoami(mock.Mock(set=None))
        text = out.getvalue()
        first = text.splitlines()[0]
        self.assertTrue(first.startswith("lan-lib-search Skill v3.4（"), first)
        self.assertEqual("lan-lib-search Skill v3.4（版本检查已关闭）", first)
        self.assertEqual(0, fetch.call_count)   # 关闭时不去问中心
        self.assertIn("中心认定身份：张三（StaticIp）", text)


# ---------------------------------------------------------------- argparse


class ScopeArgumentTests(unittest.TestCase):
    def test_scope_choices_include_department(self):
        parser = q.build_parser()
        for scope in ("all", "department", "self", "others"):
            args = parser.parse_args(["search", "水安全", "--scope", scope])
            self.assertEqual(scope, args.scope)

    def test_scope_default_is_all(self):
        parser = q.build_parser()
        self.assertEqual("all", parser.parse_args(["search", "水安全"]).scope)

    def test_scopeless_invalid_value_rejected(self):
        parser = q.build_parser()
        with self.assertRaises(SystemExit):
            with mock.patch("sys.stderr", io.StringIO()):
                parser.parse_args(["search", "水安全", "--scope", "colleagues"])

    def test_field_choices(self):
        parser = q.build_parser()
        self.assertEqual("all", parser.parse_args(["search", "x"]).field)
        self.assertEqual("title", parser.parse_args(["search", "x", "--field", "title"]).field)
        with self.assertRaises(SystemExit):
            with mock.patch("sys.stderr", io.StringIO()):
                parser.parse_args(["search", "x", "--field", "body"])


# ---------------------------------------------------------------- 本机通道：scope/field 透传


class LocalChannelScopeTests(_TempHome):
    """本机通道（有桌面端在跑）→ 请求必须打到本机回环的 /api/v2/federated/search。"""

    def _run_local(self, argv: list[str], payload: dict):
        captured: list[str] = []
        out = io.StringIO()

        def fake_local_get(path_and_query: str, timeout: float = 2.0, with_admin: bool = True):
            captured.append(path_and_query)
            return payload

        with mock.patch.object(q, "local_available", return_value=True), \
             mock.patch.object(q, "local_libraries", return_value=[
                 {"name": "张三", "lib_name": "张三的库", "local": True, "online": True, "doc_count": 5}]), \
             mock.patch.object(q, "_local_get_json", side_effect=fake_local_get), \
             mock.patch.object(q, "personal_name", return_value="张三"), \
             mock.patch("sys.stdout", out):
            code = q.main(argv)
        return code, captured, out.getvalue()

    def test_scope_department_reaches_federated_endpoint(self):
        payload = {"results": [], "libraries": []}
        code, captured, _ = self._run_local(["search", "水安全", "--scope", "department"], payload)
        joined = " ".join(captured)
        self.assertIn("/api/v2/federated/search", joined)
        self.assertIn("scope=department", joined)

    def test_scope_all_does_not_send_scope_param(self):
        code, captured, _ = self._run_local(["search", "水安全"], {"results": [], "libraries": []})
        self.assertNotIn("scope=", " ".join(captured))

    def test_field_title_propagates_to_federated(self):
        code, captured, _ = self._run_local(["search", "水安全", "--field", "title"], {"results": [], "libraries": []})
        self.assertIn("field=title", " ".join(captured))

    def test_scope_self_hits_local_search_only(self):
        payload = {"results": [{"lib_name": "张三的库", "lib_id": "a", "title": "水安全规划",
                                "path": "a.md", "raw_path": "a.md", "doc_ref": "d" * 16,
                                "ext": "md", "snippet": "水安全", "table_count": 0, "score": -1.0}]}
        code, captured, out = self._run_local(["search", "水安全", "--scope", "self"], payload)
        joined = " ".join(captured)
        self.assertIn("/api/search", joined)
        self.assertNotIn("/api/v2/federated/search", joined)

    def test_scope_self_with_field_title_propagates(self):
        code, captured, _ = self._run_local(["search", "水安全", "--scope", "self", "--field", "title"], {"results": []})
        self.assertIn("field=title", " ".join(captured))


# ---------------------------------------------------------------- 本机通道：is_self 分组


class LocalChannelIsSelfTests(_TempHome):
    def _rows(self):
        return {
            "results": [
                {"libOwner": "张三", "libName": "张三的库", "libKey": "k1", "title": "我的水安全规划",
                 "path": "a.md", "rawPath": "a.md", "docRef": "1" * 16, "ext": "md",
                 "snippet": "水安全", "tableCount": 0, "rawScore": -3.0, "isSelf": True},
                {"libOwner": "李四", "libName": "李四的库", "libKey": "k2", "title": "同事的水安全规划",
                 "path": "b.md", "rawPath": None, "docRef": "2" * 16, "ext": "md",
                 "snippet": "水安全", "tableCount": 0, "rawScore": -2.0, "isSelf": False},
            ],
            "libraries": [],
        }

    def _run(self, argv):
        captured: list[str] = []

        def fake_local_get(path_and_query: str, timeout: float = 2.0, with_admin: bool = True):
            captured.append(path_and_query)
            return self._rows()

        out = io.StringIO()
        with mock.patch.object(q, "local_available", return_value=True), \
             mock.patch.object(q, "local_libraries", return_value=[
                 {"name": "张三", "lib_name": "张三的库", "local": True, "online": True, "doc_count": 5}]), \
             mock.patch.object(q, "_local_get_json", side_effect=fake_local_get), \
             mock.patch.object(q, "personal_name", return_value="张三"), \
             mock.patch.object(q, "remember_search_refs"), \
             mock.patch.object(q, "load_config", return_value={}), \
             mock.patch("sys.stdout", out):
            code = q.main(argv)
        return code, captured, out.getvalue()

    def test_scope_all_groups_self_and_others(self):
        code, _, text = self._run(["search", "水安全", "--scope", "all"])
        self.assertIn("=== 我的知识库 ===", text)
        self.assertIn("=== 同事共享知识库 ===", text)
        self.assertIn("我的水安全规划", text)
        self.assertIn("同事的水安全规划", text)

    def test_scope_department_keeps_both_groups(self):
        code, captured, text = self._run(["search", "水安全", "--scope", "department"])
        self.assertIn("scope=department", " ".join(captured))
        self.assertIn("=== 我的知识库 ===", text)
        self.assertIn("=== 同事共享知识库 ===", text)

    def test_scope_others_excludes_self_rows(self):
        code, _, text = self._run(["search", "水安全", "--scope", "others"])
        self.assertNotIn("=== 我的知识库 ===", text)
        self.assertNotIn("我的水安全规划", text)
        self.assertIn("同事的水安全规划", text)


# ---------------------------------------------------------------- 纯 Skill（hub）通道：is_self 分组


class HubChannelIsSelfTests(_TempHome):
    def _hub_service(self, is_self_values: dict):
        libs = [
            {"lib_key": "k-mine", "name": "张三", "lib_name": "张三的库", "doc_count": 3, "online": True,
             "is_self": is_self_values.get("张三", False)},
            {"lib_key": "k-peer", "name": "李四", "lib_name": "李四的库", "doc_count": 7, "online": True,
             "is_self": is_self_values.get("李四", False)},
        ]
        rows = [
            {"lib_key": "k-mine", "lib_owner": "张三", "lib_name": "张三的库", "doc_ref": "a" * 16,
             "file": "mine.md", "title": "我的水安全台帐", "ext": "md", "snippet": "水安全", "table_count": 0,
             "is_self": is_self_values.get("张三", False)},
            {"lib_key": "k-peer", "lib_owner": "李四", "lib_name": "李四的库", "doc_ref": "b" * 16,
             "file": "peer.md", "title": "同事的水安全规划", "ext": "md", "snippet": "水安全", "table_count": 0,
             "is_self": is_self_values.get("李四", False)},
        ]
        return self._service({
            "/api/v2/hub/skill/libs": {"ok": True, "libraries": libs},
            "/api/v2/hub/skill/search": {"ok": True, "results": rows},
        })

    def _run(self, argv):
        out = io.StringIO()
        with mock.patch.object(q, "choose_channel", return_value="hub"), \
             mock.patch.object(q, "personal_name", return_value="张三"), \
             mock.patch.object(q, "remember_search_refs"), \
             mock.patch.object(q, "load_config", return_value={}), \
             mock.patch("sys.stdout", out):
            code = q.main(argv)
        return code, out.getvalue()

    def test_hub_scope_department_splits_by_is_self(self):
        self._hub_service({"张三": True})
        code, text = self._run(["search", "水安全", "--scope", "department"])
        self.assertIn("=== 我的知识库 ===", text)
        self.assertIn("我的水安全台帐", text)
        self.assertIn("=== 同事共享知识库 ===", text)
        self.assertIn("同事的水安全规划", text)

    def test_hub_scope_all_splits_by_is_self(self):
        self._hub_service({"张三": True})
        code, text = self._run(["search", "水安全", "--scope", "all"])
        self.assertIn("=== 我的知识库 ===", text)
        self.assertIn("=== 同事共享知识库 ===", text)

    def test_hub_scope_others_excludes_is_self(self):
        self._hub_service({"张三": True})
        code, text = self._run(["search", "水安全", "--scope", "others"])
        self.assertNotIn("=== 我的知识库 ===", text)
        self.assertNotIn("我的水安全台帐", text)
        self.assertIn("同事的水安全规划", text)

    def test_old_hub_without_is_self_treats_all_as_peers(self):
        # 老中心不下发 is_self：全部 false → 不能把别人的库误算成我的
        self._hub_service({})
        code, text = self._run(["search", "水安全", "--scope", "others"])
        self.assertNotIn("=== 我的知识库 ===", text)
        self.assertIn("我的水安全台帐", text)      # 标题里带「我的」，但它确实是“同事库”分组里的行
        self.assertIn("同事共享知识库", text)

    def test_hub_scope_department_without_is_self_support_still_works(self):
        self._hub_service({})
        code, text = self._run(["search", "水安全", "--scope", "department"])
        # 老中心：没有「我的库」概念，全部归同事栏
        self.assertNotIn("=== 我的知识库 ===", text)
        self.assertIn("=== 同事共享知识库 ===", text)


# ---------------------------------------------------------------- 早退：纯 Skill 的 --scope self


class HubChannelSelfTests(_TempHome):
    def test_hub_scope_self_returns_empty_without_hitting_center_search(self):
        svc = self._service({"/api/v2/hub/skill/libs": {"ok": True, "libraries": []},
                             "/api/v2/hub/skill/search": {"ok": True, "results": []}})
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(q, "choose_channel", return_value="hub"), \
             mock.patch.object(q, "load_config", return_value={}), \
             mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            code = q.main(["search", "水安全", "--scope", "self"])
        self.assertIn("本机未检测到 LanDocShare 桌面端", err.getvalue())
        # 绝不能把查询词发给中心
        self.assertNotIn("/api/v2/hub/skill/search", [p.split("?")[0] for p in svc.requests])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
