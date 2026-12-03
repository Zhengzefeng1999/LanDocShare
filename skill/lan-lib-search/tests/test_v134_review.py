"""v1.3.4 复审 #6 的 Skill 单测（仅标题 / 部门范围跨版本口径）。

覆盖：
  · `hub_skill_search` 把 `field=title` 真的放进请求参数（v1.3.4 前这里完全丢了这个参数）；
  · 旧中心响应里没有 `title_mode_supported: true` 时，客户端按标题二次过滤（只匹配 title），
    并在 stderr 提示需要升级中心；
  · 新中心声明了 `title_mode_supported: true` 就**不**做二次过滤（信任服务端口径）；
  · 本机通道 `--scope department` 遇到旧桌面端（响应里没有 `scopeApplied == "department"`）时，
    客户端排除 LocalOnly 私有库的命中；旧接口连 scope 字段都没有时在 stderr 说明需升级桌面端。

跑法：
    PYTHONUTF8=1 python -m unittest discover -s skill/lan-lib-search/tests -v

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
_spec = importlib.util.spec_from_file_location("lanlib_query_v134", _SCRIPT)
q = importlib.util.module_from_spec(_spec)
sys.modules["lanlib_query_v134"] = q
_spec.loader.exec_module(q)  # type: ignore[union-attr]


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

    def _hub(self, routes: dict, username: str = "张三") -> FakeService:
        q._PLAIN_HTTP_WARNED.append(True)
        routes = {"/api/v2/hub/skill/whoami": {"ok": True, "username": username, "authMode": "StaticIp"},
                  **routes}
        svc = FakeService(routes)
        self.addCleanup(svc.close)
        p = mock.patch.dict(os.environ, {"LANLIB_REGISTRY": f"http://127.0.0.1:{svc.port}"})
        p.start()
        self.addCleanup(p.stop)
        return svc


# ---------------------------------------------------------------- 中心通道：field 透传


class HubSkillSearchFieldTests(_TempHome):
    def test_hub_skill_search_sends_field_title(self):
        svc = self._hub({
            "/api/v2/hub/skill/search": {
                "ok": True, "field": "title", "title_mode_supported": True,
                "results": [{"lib_owner": "张三", "title": "水安全规划", "file": "a.md"}],
            }
        })
        rows = q.hub_skill_search("水安全", field="title")
        self.assertEqual(1, len(rows))
        self.assertEqual("title", svc.query_of("/api/v2/hub/skill/search").get("field"))

    def test_hub_skill_search_omits_field_for_all(self):
        svc = self._hub({
            "/api/v2/hub/skill/search": {
                "ok": True, "field": "all", "title_mode_supported": True,
                "results": [{"lib_owner": "张三", "title": "水安全规划", "file": "a.md"}],
            }
        })
        q.hub_skill_search("水安全", field="all")
        self.assertNotIn("field", svc.query_of("/api/v2/hub/skill/search"))


# ---------------------------------------------------------------- 旧中心：标题二次过滤


class LegacyHubTitleFallbackTests(_TempHome):
    def _rows(self):
        return {
            "results": [
                # 标题里真含「水安全」→ 应保留
                {"lib_owner": "张三", "title": "水安全规划报告", "file": "a.md", "snippet": "水安全"},
                # 标题里不含「水安全」，只是正文/片段命中 → 旧中心会返回，客户端必须过滤掉
                {"lib_owner": "张三", "title": "随便一个标题", "file": "b.md", "snippet": "水安全"},
                # 标题含 include 但也含排除词「草案」→ 排除
                {"lib_owner": "李四", "title": "水安全规划草案", "file": "c.md", "snippet": "x"},
            ]
        }

    def test_legacy_hub_filters_by_title_only_and_warns(self):
        self._hub({"/api/v2/hub/skill/search": self._rows()})   # 故意不给 title_mode_supported
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            rows = q.hub_skill_search("水安全 -草案", field="title")
        self.assertEqual(["水安全规划报告"], [r["title"] for r in rows])
        self.assertIn("title_mode_supported", err.getvalue())

    def test_new_hub_declaring_support_skips_client_filter(self):
        body = self._rows()
        body["title_mode_supported"] = True
        self._hub({"/api/v2/hub/skill/search": body})
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            rows = q.hub_skill_search("水安全 -草案", field="title")
        # 服务端已按标题检索 → 客户端原样采用（3 条都在）
        self.assertEqual(3, len(rows))
        self.assertNotIn("title_mode_supported", err.getvalue())

    def test_title_helpers_match_only_title(self):
        self.assertTrue(q._title_matches("水安全规划报告", ["水安全"], []))
        # 排除词只看标题：标题里没有就是命中，哪怕调用方另有「路径/正文含排除词」的场景
        self.assertTrue(q._title_matches("水安全规划报告", ["水安全"], ["草案"]))
        self.assertFalse(q._title_matches("水安全规划草案", ["水安全"], ["草案"]))
        self.assertFalse(q._title_matches("随便标题", ["水安全"], []))
        self.assertIsNone(q._parse_query_terms_for_title("   "))
        self.assertEqual((["水安全"], ["草案"]), q._parse_query_terms_for_title("水安全 -草案"))


# ---------------------------------------------------------------- 旧本机：department 兜底


class LegacyLocalDepartmentScopeTests(_TempHome):
    """本机通道 scope=department：旧桌面端忽略 scope，客户端必须自己兜底。"""

    def _run(self, payload: dict):
        captured: list[str] = []
        err = io.StringIO()

        def fake_local_get(path_and_query: str, timeout: float = 2.0, with_admin: bool = True):
            captured.append(path_and_query)
            return payload

        local_libs = [
            {"name": "张三", "lib_name": "部门共享库", "local": True, "online": True,
             "doc_count": 3, "scope": "Department"},
            {"name": "张三", "lib_name": "本机私库", "local": True, "online": True,
             "doc_count": 2, "scope": "LocalOnly"},
        ]
        with mock.patch.object(q, "local_available", return_value=True), \
             mock.patch.object(q, "local_libraries", return_value=local_libs), \
             mock.patch.object(q, "_local_get_json", side_effect=fake_local_get), \
             mock.patch.object(q, "load_config", return_value={"weights": {}}), \
             mock.patch.object(q, "personal_name", return_value="张三"), \
             mock.patch("sys.stderr", err):
            merged, found, _source, _libs = q._collect_rows(
                "水安全", "department", "", "", False, 5, "", "local")
        return merged, found, captured, err

    def test_old_desktop_ignoring_scope_is_compensated_on_client(self):
        # 旧桌面端：没有 scopeApplied，且把私库命中一起返回了
        payload = {
            "results": [
                {"isSelf": True, "libName": "部门共享库", "title": "共享命中",
                 "path": "a.md", "rawPath": "a.md", "ext": "md", "snippet": "水安全"},
                {"isSelf": True, "libName": "本机私库", "title": "私库命中",
                 "path": "b.md", "rawPath": "b.md", "ext": "md", "snippet": "水安全"},
            ],
            "libraries": [],
        }
        merged, _found, captured, err = self._run(payload)
        # 请求里确实带了 scope=department
        self.assertTrue(any("scope=department" in c for c in captured))
        titles = [r.get("title") for r in merged]
        self.assertIn("共享命中", titles)
        self.assertNotIn("私库命中", titles)
        self.assertIn("scope", err.getvalue())   # 明确提示旧桌面端

    def test_new_desktop_reporting_department_scope_keeps_results(self):
        payload = {
            "scopeApplied": "department",
            "results": [
                {"isSelf": True, "libName": "部门共享库", "title": "共享命中",
                 "path": "a.md", "rawPath": "a.md", "ext": "md", "snippet": "水安全"},
            ],
            "libraries": [],
        }
        merged, _found, _captured, err = self._run(payload)
        self.assertEqual(["共享命中"], [r.get("title") for r in merged])
        self.assertEqual("", err.getvalue().strip())


if __name__ == "__main__":
    unittest.main()
