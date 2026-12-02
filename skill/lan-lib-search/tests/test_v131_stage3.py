"""v1.3.1 第三阶段的单测：P3-1（tables --doc 缓存反查 / --lib 精确优先模糊回退 /
--take 与 group_self_first / hub 点名同事多库限定 / _clean 剥控制序列 / HTTPError
读上限）与 P3-7（明文凭据 ACL 收紧非致命）。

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
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "query.py"
_spec = importlib.util.spec_from_file_location("lanlib_query_stage3", _SCRIPT)
q = importlib.util.module_from_spec(_spec)
sys.modules["lanlib_query_stage3"] = q
_spec.loader.exec_module(q)  # type: ignore[union-attr]


def _unused_port() -> int:
    """拿一个当前没人监听的回环高位端口（bind(0) 后立刻释放）。"""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class FakeService:
    """极小的本地 HTTP 服务：按路径返回预置 JSON，并记录请求路径。"""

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

    def paths(self) -> list[str]:
        return [p.split("?", 1)[0] for p in self.requests]


class _TempHome(unittest.TestCase):
    """每个用例一个临时 LANLIB_HOME / LANDOC_HOME，绝不碰真实用户目录与本机桌面端。"""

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

    def _hub(self, routes: dict) -> FakeService:
        """纯 Skill 通道的假中心（whoami 认人 + 自定义路由）。"""
        q._PLAIN_HTTP_WARNED.append(True)   # 测通道逻辑，不测明文 HTTP 告警
        routes = {"/api/v2/hub/skill/whoami": {"ok": True, "username": "张三", "authMode": "StaticIp"},
                  **routes}
        svc = FakeService(routes)
        self.addCleanup(svc.close)
        self._registry(svc)
        return svc

    def _registry(self, svc: FakeService) -> None:
        p = mock.patch.dict(os.environ, {"LANLIB_REGISTRY": f"http://127.0.0.1:{svc.port}"})
        p.start()
        self.addCleanup(p.stop)

    def _write_refs_cache(self, refs: dict) -> None:
        (self.lanlib / q.LAST_REFS_FILE).write_text(
            json.dumps({"saved_at": time.time(), "refs": refs}, ensure_ascii=False), encoding="utf-8")


# ---------------------------------------------------------------- P3-1 #1：doc_ref → 库 缓存


class SearchRefCacheTests(_TempHome):
    REF = "a" * 16

    def test_remember_then_lookup_round_trip(self):
        q.remember_search_refs([{"doc_ref": self.REF, "lib_name": "李四的库", "lib_key": "lib-k",
                                 "lib_id": "lib-k", "title": "报告", "path": "报告.md", "is_self": False}])
        entry = q.lookup_search_ref(self.REF)
        self.assertEqual("lib-k", entry.get("lib_key"))
        self.assertEqual("李四的库", entry.get("lib_name"))
        self.assertEqual("lib-k", entry.get("lib_id"))

    def test_lookup_miss_returns_empty(self):
        self.assertEqual({}, q.lookup_search_ref("b" * 16))
        self.assertEqual({}, q.lookup_search_ref(""))

    def test_expired_entry_is_ignored(self):
        self._write_refs_cache({self.REF: {"lib_name": "旧库", "lib_key": "k", "lib_id": "k",
                                           "saved_at": time.time() - 40 * 86400}})
        self.assertEqual({}, q.lookup_search_ref(self.REF))

    def test_corrupt_saved_at_does_not_crash(self):
        # 缓存文件可能被手改：saved_at 非数字时按过期处理，绝不让查询崩掉
        self._write_refs_cache({self.REF: {"lib_name": "库", "lib_key": "k", "lib_id": "k",
                                           "saved_at": "abc"}})
        self.assertEqual({}, q.lookup_search_ref(self.REF))
        q.remember_search_refs([{"doc_ref": "c" * 16, "lib_name": "新库", "lib_key": "k2",
                                 "lib_id": "k2", "title": "t", "path": "p", "is_self": False}])
        self.assertEqual("k2", q.lookup_search_ref("c" * 16).get("lib_key"))

    def test_search_populates_cache_for_tables(self):
        svc = self._hub({
            "/api/v2/hub/skill/libs": {"ok": True, "libraries": [
                {"lib_key": "lib-k", "name": "李四", "lib_name": "李四的库", "online": True}]},
            "/api/v2/hub/skill/search": {"ok": True, "results": [
                {"lib_key": "lib-k", "lib_owner": "李四", "lib_name": "李四的库",
                 "doc_ref": self.REF, "file": "报告.md", "title": "同事报告",
                 "ext": "md", "snippet": "水安全", "table_count": 0}]},
        })
        out = io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", io.StringIO()):
            code = q.cmd_search(q.build_parser().parse_args(["search", "水安全", "--json"]))
        self.assertEqual(0, code)
        entry = q.lookup_search_ref(self.REF)
        self.assertEqual("lib-k", entry.get("lib_key"))
        self.assertEqual("李四的库", entry.get("lib_name"))


class TablesAutoLibTests(_TempHome):
    REF = "e" * 16

    def _hub(self) -> FakeService:
        svc = super()._hub({
            "/api/v2/hub/skill/libs": {"ok": True, "libraries": [
                {"lib_key": "lib-kkkk", "name": "李四", "lib_name": "李四的库", "online": True}]},
            "/api/v2/hub/skill/tables": {"ok": True, "tables": [
                {"index": 1, "context": "特征水位", "markdown": "| a | b |"}]},
        })
        self._svc = svc
        return svc

    def test_tables_doc_without_lib_resolves_from_cache(self):
        svc = self._hub()
        self._write_refs_cache({self.REF: {"lib_name": "李四的库", "lib_key": "lib-kkkk",
                                           "lib_id": "lib-kkkk", "title": "报告",
                                           "path": "报告.md", "is_self": False,
                                           "saved_at": time.time()}})
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            code = q.cmd_tables(q.build_parser().parse_args(["tables", "--doc", self.REF]))
        self.assertEqual(0, code)
        self.assertIn("| a | b |", out.getvalue())
        # 缓存里的库名 → 中心名单精确解析出 lib_key，透传 lib=lib-kkkk（不是姓名）
        tables_reqs = [p for p in svc.requests if p.startswith("/api/v2/hub/skill/tables")]
        self.assertTrue(tables_reqs)
        self.assertIn("lib=lib-kkkk", tables_reqs[0])
        self.assertIn("最近一次搜索缓存", err.getvalue())

    def test_tables_doc_without_lib_errors_when_cache_misses(self):
        svc = self._hub()
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            code = q.cmd_tables(q.build_parser().parse_args(["tables", "--doc", self.REF]))
        self.assertEqual(2, code)
        self.assertIn("--lib", err.getvalue())
        self.assertNotIn("/api/v2/hub/skill/tables", svc.paths())


# ---------------------------------------------------------------- P3-1 #2：--lib 精确优先 / 模糊回退 / 多候选报错


class LibMatchStrategyTests(_TempHome):
    def _hub_with_libs(self, libs: list[dict], results: list[dict] | None = None) -> FakeService:
        return self._hub({
            "/api/v2/hub/skill/libs": {"ok": True, "libraries": libs},
            "/api/v2/hub/skill/search": {"ok": True, "results": results or []},
        })

    def test_exact_match_beats_fuzzy_lookalike(self):
        # 「张三」必须精确命中张三，不能因为「张三丰」也在名单里就模糊歧义
        svc = self._hub_with_libs([
            {"lib_key": "lib-a", "name": "张三", "lib_name": "张三的库", "online": True},
            {"lib_key": "lib-b", "name": "张三丰", "lib_name": "张三丰的库", "online": True},
        ], results=[{"lib_key": "lib-a", "lib_owner": "张三", "lib_name": "张三的库",
                     "doc_ref": "c" * 16, "file": "a.md", "title": "张三的报告",
                     "ext": "md", "snippet": "水安全", "table_count": 0}])
        out = io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", io.StringIO()):
            code = q.cmd_search(q.build_parser().parse_args(["search", "水安全", "--lib", "张三", "--json"]))
        self.assertEqual(0, code)
        payload = json.loads(out.getvalue())
        self.assertEqual(["张三的报告"], [r["title"] for r in payload["results"]])
        search_reqs = [p for p in svc.requests if p.startswith("/api/v2/hub/skill/search")]
        self.assertIn("lib=%E5%BC%A0%E4%B8%89", search_reqs[0])          # 选择器=张三
        self.assertNotIn("lib=lib-a", search_reqs[0])

    def test_fuzzy_fallback_when_no_exact_hit(self):
        # 名单里没有叫「陈」的人 → 模糊回退命中陈鋆（大小写不敏感对英文同理）
        svc = self._hub_with_libs([
            {"lib_key": "lib-c", "name": "陈鋆", "lib_name": "陈鋆的库", "online": True},
        ], results=[{"lib_key": "lib-c", "lib_owner": "陈鋆", "lib_name": "陈鋆的库",
                     "doc_ref": "d" * 16, "file": "c.md", "title": "陈鋆的报告",
                     "ext": "md", "snippet": "水安全", "table_count": 0}])
        out = io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", io.StringIO()):
            code = q.cmd_search(q.build_parser().parse_args(["search", "水安全", "--lib", "陈", "--json"]))
        self.assertEqual(0, code)
        search_reqs = [p for p in svc.requests if p.startswith("/api/v2/hub/skill/search")]
        self.assertIn("lib=%E9%99%88%E9%8B%86", search_reqs[0])          # 选择器收敛成陈鋆

    def test_fuzzy_match_is_case_insensitive(self):
        svc = self._hub_with_libs([
            {"lib_key": "lib-t", "name": "Tom", "lib_name": "Tom的库", "online": True}],
            results=[{"lib_key": "lib-t", "lib_owner": "Tom", "lib_name": "Tom的库",
                      "doc_ref": "t" * 16, "file": "t.md", "title": "Tom的报告",
                      "ext": "md", "snippet": "水安全", "table_count": 0}])
        out = io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", io.StringIO()):
            code = q.cmd_search(q.build_parser().parse_args(["search", "水安全", "--lib", "tom", "--json"]))
        self.assertEqual(0, code)
        self.assertEqual(["Tom的报告"], [r["title"] for r in json.loads(out.getvalue())["results"]])
        search_reqs = [p for p in svc.requests if p.startswith("/api/v2/hub/skill/search")]
        self.assertIn("lib=Tom", search_reqs[0])   # 选择器收敛成主人名 Tom（大小写不敏感命中）

    def test_fuzzy_multi_candidates_errors_and_lists_them(self):
        svc = self._hub_with_libs([
            {"lib_key": "lib-a", "name": "张三", "lib_name": "张三的库", "online": True},
            {"lib_key": "lib-b", "name": "张三丰", "lib_name": "张三丰的库", "online": True}])
        err = io.StringIO()
        with mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", err):
            code = q.cmd_search(q.build_parser().parse_args(["search", "水安全", "--lib", "张", "--json"]))
        self.assertEqual(2, code)
        self.assertIn("多个候选", err.getvalue())
        self.assertIn("张三", err.getvalue())
        self.assertIn("张三丰", err.getvalue())
        self.assertNotIn("/api/v2/hub/skill/search", svc.paths())        # 不发任何查询

    def test_zero_hit_errors(self):
        svc = self._hub_with_libs([
            {"lib_key": "lib-a", "name": "张三", "lib_name": "张三的库", "online": True}])
        err = io.StringIO()
        with mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", err):
            code = q.cmd_search(q.build_parser().parse_args(["search", "水安全", "--lib", "王五", "--json"]))
        self.assertEqual(2, code)
        self.assertIn("没有命中任何库", err.getvalue())
        self.assertNotIn("/api/v2/hub/skill/search", svc.paths())


# ---------------------------------------------------------------- P3-1 #3：hub 点名同事多库限定 + --take / group_self_first


class HubNamedColleagueMultiLibTests(_TempHome):
    def _hub(self) -> FakeService:
        return super()._hub({
            "/api/v2/hub/skill/libs": {"ok": True, "libraries": [
                {"lib_key": "lib-a", "name": "李四", "lib_name": "李四的库", "online": True},
                {"lib_key": "lib-b", "name": "李四", "lib_name": "李四的规范库", "online": True},
                {"lib_key": "lib-z", "name": "王五", "lib_name": "王五的库", "online": True}]},
            "/api/v2/hub/skill/search": {"ok": True, "results": [
                {"lib_key": "lib-a", "lib_owner": "李四", "lib_name": "李四的库",
                 "doc_ref": "1" * 16, "file": "a.md", "title": "李四的库命中",
                 "ext": "md", "snippet": "水安全", "table_count": 0},
                {"lib_key": "lib-b", "lib_owner": "李四", "lib_name": "李四的规范库",
                 "doc_ref": "2" * 16, "file": "b.md", "title": "李四的规范库命中",
                 "ext": "md", "snippet": "水安全", "table_count": 0},
                # 服务端本不该返回王五（选择器=李四）；伪造一条验证客户端兜底过滤
                {"lib_key": "lib-z", "lib_owner": "王五", "lib_name": "王五的库",
                 "doc_ref": "3" * 16, "file": "z.md", "title": "不该出现",
                 "ext": "md", "snippet": "水安全", "table_count": 0}]},
        })

    def test_named_colleague_covers_all_his_libs_never_global_search(self):
        svc = self._hub()
        out = io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", io.StringIO()):
            code = q.cmd_search(q.build_parser().parse_args(["search", "水安全", "--lib", "李四", "--json"]))
        self.assertEqual(0, code)
        payload = json.loads(out.getvalue())
        # 只发一次检索请求，选择器=主人名（服务端按 Name 全等命中他名下全部共享库）
        search_reqs = [p for p in svc.requests if p.startswith("/api/v2/hub/skill/search")]
        self.assertEqual(1, len(search_reqs))
        self.assertIn("lib=%E6%9D%8E%E5%9B%9B", search_reqs[0])
        titles = {r["title"] for r in payload["results"]}
        self.assertIn("李四的库命中", titles)
        self.assertIn("李四的规范库命中", titles)      # 多库都要在范围内
        self.assertNotIn("不该出现", titles)           # 兜底过滤掉范围外的库

    def test_precise_lib_key_is_passed_through(self):
        # 明确给到 lib_key：选择器按原样传（服务端只查那个库）；客户端兑底仍拦掉范围外的库
        svc = self._hub()
        out = io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", io.StringIO()):
            q.cmd_search(q.build_parser().parse_args(["search", "水安全", "--lib", "lib-b", "--json"]))
        search_reqs = [p for p in svc.requests if p.startswith("/api/v2/hub/skill/search")]
        self.assertIn("lib=lib-b", search_reqs[0])
        titles = {r["title"] for r in json.loads(out.getvalue())["results"]}
        self.assertIn("李四的规范库命中", titles)
        self.assertNotIn("不该出现", titles)


class TakeAndGroupSelfFirstTests(_TempHome):
    def _local(self, results: list[dict]) -> FakeService:
        svc = FakeService({
            "/api/health": {"status": "online", "service": "landoc", "version": "1.3.1", "pid": os.getpid()},
            "/api/v2/federated/search": {"ok": True, "results": results, "libraries": []},
            "/api/v2/admin/dashboard": {"libraries": []},
        })
        self.addCleanup(svc.close)
        self._registry(svc)
        ready = {"version": "1.3.1", "localPort": svc.port,
                 "localUrl": f"http://127.0.0.1:{svc.port}/", "ownerName": "张三", "pid": os.getpid()}
        (self.landoc / ".landoc-ready").write_text(json.dumps(ready), encoding="utf-8")
        (self.landoc / "node_identity.json").write_text(
            json.dumps({"DeviceId": "dev", "LocalAdminToken": "tok-local"}), encoding="utf-8")
        (self.landoc / "workspace.json").write_text(
            json.dumps({"port": svc.port, "ownerName": "张三"}), encoding="utf-8")
        return svc

    @staticmethod
    def _row(i: int, is_self: bool, score: float) -> dict:
        return {"isSelf": is_self, "libOwner": "张三" if is_self else "李四",
                "libName": "我的库" if is_self else "李四的库", "libKey": f"kb{i}",
                "title": f"文档{i}", "path": f"d{i}.md", "rawPath": f"d{i}.md",
                "docRef": f"{i}" * 16, "ext": "md", "snippet": "水安全",
                "tableCount": 0, "rawScore": score}

    def test_take_limits_merged_results(self):
        svc = self._local([self._row(i, True, -float(i + 1)) for i in range(6)])
        out = io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", io.StringIO()):
            code = q.cmd_search(q.build_parser().parse_args(
                ["search", "水安全", "--take", "3", "--json"]))
        self.assertEqual(0, code)
        self.assertEqual(3, len(json.loads(out.getvalue())["results"]))
        self.assertIn("/api/v2/federated/search", svc.paths())

    def test_group_self_first_true_puts_self_library_first(self):
        # 自己库弱命中（-1.0） vs 同事库强命中（-10.0）：默认分组时自己的库仍在最前
        self._local([self._row(1, True, -1.0), self._row(2, False, -10.0)])
        out = io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", io.StringIO()):
            q.cmd_search(q.build_parser().parse_args(["search", "水安全", "--json"]))
        self.assertTrue(json.loads(out.getvalue())["results"][0]["is_self"])

    def test_group_self_first_false_mixes_by_relevance(self):
        q.save_config_patch({"group_self_first": False})
        self._local([self._row(1, True, -1.0), self._row(2, False, -10.0)])
        out = io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", io.StringIO()):
            q.cmd_search(q.build_parser().parse_args(["search", "水安全", "--json"]))
        self.assertFalse(json.loads(out.getvalue())["results"][0]["is_self"])


# ---------------------------------------------------------------- P3-1 #4：表格正文剥终端控制序列


class CleanEscapeTests(_TempHome):
    def test_clean_verbatim_strips_ansi_keeps_newline(self):
        self.assertEqual("| a |\n| b |", q._clean_verbatim("\x1b[31m| a |\x1b[0m\n| b |"))
        self.assertEqual("", q._clean_verbatim("\x1b]0;title\x07"))
        self.assertEqual("", q._clean_verbatim(None))

    def test_cmd_tables_output_has_no_escape_sequences(self):
        self._hub({
            "/api/v2/hub/skill/libs": {"ok": True, "libraries": [
                {"lib_key": "lib-k", "name": "李四", "lib_name": "李四的库", "online": True}]},
            "/api/v2/hub/skill/tables": {"ok": True, "tables": [
                {"index": 1, "context": "正常ctx", "markdown": "\x1b[31m| a |\x1b[0m"}]},
        })
        out = io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", io.StringIO()):
            code = q.cmd_tables(q.build_parser().parse_args(
                ["tables", "--lib", "李四", "--doc", "f" * 16]))
        self.assertEqual(0, code)
        self.assertIn("| a |", out.getvalue())
        self.assertNotIn("\x1b", out.getvalue())


# ---------------------------------------------------------------- P3-1 #5：HTTPError 错误体最多读 64 KB


class _RecordingFP:
    """记录 read() 上限参数的假响应体。"""

    def __init__(self):
        self.calls: list[int] = []

    def read(self, n=-1):  # noqa: ANN001
        self.calls.append(n)
        return b'{"error":"boom"}'


class HttpErrorReadCapTests(_TempHome):
    def test_skill_whoami_reads_at_most_65536(self):
        fp = _RecordingFP()
        err = urllib.error.HTTPError("http://127.0.0.1:1/x", 500, "oops", {}, fp)
        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": "http://127.0.0.1:1"}), \
                mock.patch.object(q, "_get_json", side_effect=err), \
                mock.patch("sys.stderr", io.StringIO()):
            q.skill_whoami()
        self.assertEqual([65536], fp.calls)

    def test_search_one_reads_at_most_65536(self):
        fp = _RecordingFP()
        err = urllib.error.HTTPError("http://127.0.0.1:1/api/search", 503, "oops", {}, fp)
        with mock.patch.object(q, "_get_json", side_effect=err):
            item = q.search_one({"name": "李四", "lib_name": "李四的库", "url": "http://127.0.0.1:1"},
                                "水安全")
        self.assertFalse(item["ok"])
        self.assertEqual("boom", item["error"])
        self.assertEqual([65536], fp.calls)


# ---------------------------------------------------------------- P3-7：明文凭据 ACL 收紧（非致命）


class AclHardenTests(_TempHome):
    def test_harden_swallows_subprocess_failure(self):
        def refuse(argv, **kw):
            raise OSError("no icacls")

        with mock.patch.object(q.subprocess, "run", refuse):
            q._harden_file_acl_windows(self.lanlib / "skill_token.json")   # 不抛即通过

    @unittest.skipUnless(os.name == "nt", "仅 Windows 走 icacls")
    def test_harden_invokes_icacls_for_current_user(self):
        seen: list[list] = []

        def spy(argv, **kw):
            seen.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, "", "")

        with mock.patch.object(q.subprocess, "run", spy):
            q._harden_file_acl_windows(self.lanlib / "x.txt")
        self.assertTrue(seen)
        self.assertEqual("icacls", seen[0][0])
        self.assertIn("/inheritance:r", seen[0])
        self.assertTrue(any(a.endswith(":F") for a in seen[0]))

    def test_plaintext_token_save_survives_acl_tool_failure(self):
        # P3-7 核心：icacls/PowerShell 全都不可用时，凭据保存（明文兜底）照样成功
        def refuse(argv, **kw):
            raise OSError("no powershell / no icacls")

        with mock.patch.object(q.subprocess, "run", refuse), \
                mock.patch("sys.stderr", io.StringIO()):
            path = q.save_skill_token("t" * 64, "张三", "")
        self.assertTrue(path.exists())

    @unittest.skipUnless(os.name == "nt", "仅 Windows 走 icacls")
    def test_plaintext_token_save_hardens_acl(self):
        icacls_calls: list[list] = []

        def spy(argv, **kw):
            if argv and argv[0] == "icacls":
                icacls_calls.append(list(argv))
                return subprocess.CompletedProcess(argv, 0, "", "")
            raise OSError("no powershell")   # DPAPI 不可用 → 明文兜底 → 仍要收紧 ACL

        with mock.patch.object(q.subprocess, "run", spy), \
                mock.patch("sys.stderr", io.StringIO()):
            path = q.save_skill_token("t" * 64, "张三", "")
        self.assertTrue(path.exists())
        self.assertTrue(any(str(path) in " ".join(c) for c in icacls_calls))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
