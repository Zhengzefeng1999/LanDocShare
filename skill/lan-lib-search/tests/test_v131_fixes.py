"""v1.3.1 修复批次的单测：P1-4 通道语义 / P1-5b 探活 / P2-5 DPAPI 编码 / P2-6 SSL 加固。

跑法：
    python -m unittest discover -s skill/lan-lib-search/tests -v

不联网（所有 HTTP 都打本机临时端口）、不写真实 %LOCALAPPDATA%
（LANLIB_HOME / LANDOC_HOME 指向临时目录），也绝不碰本机正在运行的桌面端。
"""

from __future__ import annotations

import base64
import http.server
import importlib.util
import io
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "query.py"
_spec = importlib.util.spec_from_file_location("lanlib_query_v131", _SCRIPT)
q = importlib.util.module_from_spec(_spec)
sys.modules["lanlib_query_v131"] = q
_spec.loader.exec_module(q)  # type: ignore[union-attr]


def _unused_port() -> int:
    """拿一个当前没人监听的回环端口（bind(0) 后立刻释放）。"""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class FakeService:
    """极小的本地 HTTP 服务：按路径返回预置 JSON，并记录 (路径, 请求头)。

    /api/health 默认按桌面端真实口径应答（service=landoc + pid），
    各用例可用 routes 覆盖成别的样子。
    """

    def __init__(self, routes: dict | None = None):
        self.routes = dict(routes or {})
        self.routes.setdefault("/api/health", {"status": "online", "service": "landoc",
                                               "version": "1.3.1", "pid": os.getpid()})
        self.requests: list[tuple[str, dict]] = []
        routes_, requests_ = self.routes, self.requests

        class Handler(http.server.BaseHTTPRequestHandler):
            def _handle(self):  # noqa: ANN001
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

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()
        self.added_cleanup = False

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


class SlowHealthService:
    """/api/health 故意慢半拍的服务：测 P1-5b 的探活超时注入。"""

    def __init__(self, delay: float):
        self.delay = delay
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                try:
                    if self.path.startswith("/api/health"):
                        time.sleep(outer.delay)
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    body = json.dumps({"service": "landoc", "pid": os.getpid()}).encode("utf-8")
                    self.wfile.write(body)
                except Exception:  # noqa: BLE001  客户端超时断开后写会炸，吞掉
                    pass

            def log_message(self, *a):  # 静默
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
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

    def _write_local_files(self, port: int, with_ready: bool = True,
                           ready_pid: int | None = os.getpid()) -> None:
        (self.landoc / "node_identity.json").write_text(
            json.dumps({"DeviceId": "dev", "LocalAdminToken": "tok-local"}), encoding="utf-8")
        (self.landoc / "workspace.json").write_text(
            json.dumps({"port": port, "ownerName": "张三"}), encoding="utf-8")
        if with_ready:
            ready = {"version": "1.3.1", "localPort": port,
                     "localUrl": f"http://127.0.0.1:{port}/", "ownerName": "张三"}
            if ready_pid is not None:
                ready["pid"] = ready_pid
            (self.landoc / ".landoc-ready").write_text(json.dumps(ready), encoding="utf-8")


# ---------------------------------------------------------------- P1-5b：探活 + pid 核对


class LocalAvailableProbeTests(_TempHome):
    def test_ready_file_but_no_live_service_is_false(self):
        # 就绪文件是上次启动的残留，端口后面什么都没有 → 必须判 False（原来只看文件，会误判 True）
        self._write_local_files(_unused_port())
        self.assertFalse(q.local_available())

    def test_no_local_identity_is_false_without_any_probe(self):
        self.assertFalse(q.local_available())

    def test_live_service_with_landoc_health_is_true(self):
        svc = FakeService()
        self.addCleanup(svc.close)
        self._write_local_files(svc.port)
        self.assertTrue(q.local_available())

    def test_health_with_wrong_service_is_false(self):
        svc = FakeService({"/api/health": {"service": "not-landoc", "pid": os.getpid()}})
        self.addCleanup(svc.close)
        self._write_local_files(svc.port)
        self.assertFalse(q.local_available())

    def test_health_non_json_garbage_is_false(self):
        svc = FakeService({"/api/health": {"unexpected": True}})
        self.addCleanup(svc.close)
        self._write_local_files(svc.port)
        self.assertFalse(q.local_available())

    def test_pid_mismatch_between_ready_file_and_health_is_false(self):
        # 端口被另一个进程占用（就绪文件是旧进程留下的）→ 必须识破
        svc = FakeService({"/api/health": {"service": "landoc", "pid": os.getpid()}})
        self.addCleanup(svc.close)
        self._write_local_files(svc.port, ready_pid=999999)
        self.assertFalse(q.local_available())

    def test_ready_file_without_pid_passes_when_probe_ok(self):
        svc = FakeService()
        self.addCleanup(svc.close)
        self._write_local_files(svc.port, ready_pid=None)
        self.assertTrue(q.local_available())

    def test_health_without_pid_is_lenient_when_probe_and_service_ok(self):
        # 老版本桌面端的 /api/health 不带 pid：无从核对就以「探活成功 + service==landoc」为准
        svc = FakeService({"/api/health": {"service": "landoc"}})
        self.addCleanup(svc.close)
        self._write_local_files(svc.port, ready_pid=424242)
        self.assertTrue(q.local_available())

    def test_probe_timeout_is_injectable(self):
        svc = SlowHealthService(delay=0.5)
        self.addCleanup(svc.close)
        self._write_local_files(svc.port)
        self.assertFalse(q.local_available(timeout=0.05))   # 注入短超时 → 立刻判死
        self.assertFalse(q.local_available())               # 默认 0.3s 也熬不过 0.5s 的慢响应

    def test_probe_never_carries_the_admin_token(self):
        svc = FakeService({"/api/health": {"service": "landoc", "pid": os.getpid()}})
        self.addCleanup(svc.close)
        self._write_local_files(svc.port)
        self.assertTrue(q.local_available())
        health_headers = [h for p, h in svc.requests if p.startswith("/api/health")]
        self.assertTrue(health_headers)
        self.assertTrue(all(q.ADMIN_TOKEN_HEADER.lower() not in h for h in health_headers))

    def test_installed_but_down_falls_back_to_hub_for_plain_search(self):
        # 本机装了但探活不通：普通检索自动回退 hub 通道，不往死端口上撞
        svc = FakeService({
            "/api/v2/hub/skill/whoami": {"ok": True, "username": "张三", "authMode": "StaticIp"},
            "/api/v2/hub/skill/libs": {"ok": True, "libraries": [
                {"lib_key": "lib-b", "name": "李四", "lib_name": "李四的库", "online": True}]},
            "/api/v2/hub/skill/search": {"ok": True, "results": []},
        })
        self.addCleanup(svc.close)
        self._write_local_files(_unused_port())   # 本机文件在、服务不在
        buf, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": f"http://127.0.0.1:{svc.port}"}), \
                mock.patch("sys.stdout", buf), mock.patch("sys.stderr", err):
            code = q.cmd_search(q.build_parser().parse_args(["search", "水安全", "--json"]))
        payload = json.loads(buf.getvalue())
        self.assertEqual("hub", payload["channel"])
        self.assertNotIn("/api/search", svc.urls())
        self.assertIn("/api/v2/hub/skill/search", svc.urls())


class ScopeSelfHardErrorTests(_TempHome):
    def test_scope_self_hard_errors_when_installed_but_desktop_down(self):
        # P1-5b：装了桌面端但探活不通 + 显式 --scope self → 硬报错非 0 退出，不静默 0 条
        self._write_local_files(_unused_port())
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            code = q.cmd_search(q.build_parser().parse_args(["search", "水安全", "--scope", "self"]))
        self.assertEqual(3, code)
        self.assertIn("本机 LanDocShare 桌面端未运行，请先启动桌面端", err.getvalue())

    def test_scope_self_without_desktop_installed_goes_soft_via_hub(self):
        # 对照组：压根没装（landoc 目录为空）→ 不硬报错，由 hub 通道软提示 + 空结果
        svc = FakeService({
            "/api/v2/hub/skill/whoami": {"ok": True, "username": "张三", "authMode": "StaticIp"},
            "/api/v2/hub/skill/libs": {"ok": True, "libraries": []},
        })
        self.addCleanup(svc.close)
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": f"http://127.0.0.1:{svc.port}"}), \
                mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            code = q.cmd_search(q.build_parser().parse_args(["search", "水安全", "--scope", "self", "--json"]))
        self.assertEqual(4, code)
        self.assertNotIn("本机 LanDocShare 桌面端未运行", err.getvalue())
        self.assertIn("本机未检测到 LanDocShare 桌面端", err.getvalue())
        self.assertEqual([], json.loads(out.getvalue())["results"])


# ---------------------------------------------------------------- P1-4：通道语义修正


class HubChannelScopeTests(_TempHome):
    def _fake_hub(self, routes: dict) -> FakeService:
        q._PLAIN_HTTP_WARNED.append(True)   # 测通道逻辑，不测明文 HTTP 告警
        svc = FakeService(routes)
        self.addCleanup(svc.close)
        return svc

    def test_hub_scope_self_returns_empty_without_querying_hub(self):
        svc = self._fake_hub({
            "/api/v2/hub/skill/whoami": {"ok": True, "username": "张三", "authMode": "StaticIp"},
            "/api/v2/hub/skill/libs": {"ok": True, "libraries": [
                {"lib_key": "lib-x", "name": "李四", "lib_name": "李四的库", "online": True}]},
            "/api/v2/hub/skill/search": {"ok": True, "results": [
                {"lib_owner": "李四", "title": "不该出现", "file": "x.md", "doc_ref": "f" * 16,
                 "ext": "md", "snippet": "水安全"}]},
        })
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": f"http://127.0.0.1:{svc.port}"}), \
                mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            code = q.cmd_search(q.build_parser().parse_args(["search", "水安全", "--scope", "self", "--json"]))
        self.assertEqual(4, code)
        self.assertIn("本机未检测到 LanDocShare 桌面端，--scope self 无本机库可查", err.getvalue())
        self.assertEqual([], json.loads(out.getvalue())["results"])
        # 关键断言：不向 hub 发查询请求（whoami 只用于选通道）
        self.assertNotIn("/api/v2/hub/skill/search", svc.urls())
        self.assertNotIn("/api/v2/hub/skill/libs", svc.urls())

    def test_hub_scope_others_queries_hub_search(self):
        svc = self._fake_hub({
            "/api/v2/hub/skill/whoami": {"ok": True, "username": "张三", "authMode": "StaticIp"},
            "/api/v2/hub/skill/libs": {"ok": True, "libraries": [
                {"lib_key": "lib-a", "name": "李四", "lib_name": "李四的库", "doc_count": 5, "online": True}]},
            "/api/v2/hub/skill/search": {"ok": True, "results": [
                {"lib_key": "lib-a", "lib_owner": "李四", "lib_name": "李四的库",
                 "doc_ref": "eeeeeeeeeeeeeeee", "file": "报告.md", "title": "同事报告",
                 "ext": "md", "snippet": "水安全", "table_count": 0}]},
        })
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": f"http://127.0.0.1:{svc.port}"}), \
                mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            code = q.cmd_search(q.build_parser().parse_args(["search", "水安全", "--scope", "others"]))
        self.assertEqual(0, code)
        self.assertIn("/api/v2/hub/skill/search", svc.urls())
        self.assertIn("同事报告", out.getvalue())

    def test_hub_tables_passes_resolved_lib_id(self):
        # P1-4：tables 在 hub 通道把解析出的 lib_id（lib_key）透传给 lib= 参数
        svc = self._fake_hub({
            "/api/v2/hub/skill/whoami": {"ok": True, "username": "张三", "authMode": "StaticIp"},
            "/api/v2/hub/skill/libs": {"ok": True, "libraries": [
                {"lib_key": "lib-aaaaaaaaaaaa", "name": "李四", "lib_name": "李四的库", "online": True}]},
            "/api/v2/hub/skill/tables": {"ok": True, "tables": [
                {"index": 1, "context": "特征水位", "markdown": "| a | b |"}]},
        })
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": f"http://127.0.0.1:{svc.port}"}), \
                mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            code = q.cmd_tables(q.build_parser().parse_args(
                ["tables", "--lib", "李四", "--doc", "eeeeeeeeeeeeeeee"]))
        self.assertEqual(0, code)
        tables_reqs = [p for p, _ in svc.requests if p.startswith("/api/v2/hub/skill/tables")]
        self.assertTrue(tables_reqs)
        self.assertIn("lib=lib-aaaaaaaaaaaa", tables_reqs[0])
        self.assertNotIn("lib=%E6%9D%8E%E5%9B%9B", tables_reqs[0])   # 不是把姓名当 lib 传

    def test_hub_tables_falls_back_to_name_when_lib_unknown(self):
        # 解析不出 lib_id（名单里没有这个人）→ 按姓名透传（老中心兼容）
        svc = self._fake_hub({
            "/api/v2/hub/skill/whoami": {"ok": True, "username": "张三", "authMode": "StaticIp"},
            "/api/v2/hub/skill/libs": {"ok": True, "libraries": []},
            "/api/v2/hub/skill/tables": {"ok": True, "tables": [{"markdown": "| a |"}]},
        })
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": f"http://127.0.0.1:{svc.port}"}), \
                mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            code = q.cmd_tables(q.build_parser().parse_args(
                ["tables", "--lib", "王五", "--doc", "eeeeeeeeeeeeeeee"]))
        self.assertEqual(0, code)
        tables_reqs = [p for p, _ in svc.requests if p.startswith("/api/v2/hub/skill/tables")]
        self.assertIn("lib=%E7%8E%8B%E4%BA%94", tables_reqs[0])   # 王五


class LocalChannelScopeTests(_TempHome):
    def _fake_local(self, routes: dict) -> FakeService:
        svc = FakeService(routes)
        self.addCleanup(svc.close)
        self._write_local_files(svc.port)
        return svc

    def test_scope_self_hits_local_api_search_only_never_federated(self):
        svc = self._fake_local({
            "/api/search": {"results": [
                {"lib_name": "我的库", "lib_id": "kb1", "title": "我的报告",
                 "path": "项目/我的报告.md", "raw_path": "项目/我的报告.md",
                 "doc_ref": "aaaaaaaaaaaaaaaa", "ext": "md", "snippet": "水安全",
                 "score": -1.0, "is_self": True}]},
            "/api/v2/admin/dashboard": {"libraries": [
                {"profile": {"id": "kb1", "name": "我的库", "scope": "Department"},
                 "progress": {"visibleDocs": 10}}]},
        })
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            code = q.cmd_search(q.build_parser().parse_args(["search", "水安全", "--scope", "self"]))
        self.assertEqual(0, code)
        self.assertIn("/api/search", svc.urls())
        # P1-4 核心断言：--scope self 绝不打 federated（不向同事广播查询词）
        self.assertNotIn("/api/v2/federated/search", svc.urls())
        self.assertIn("项目/我的报告.md", out.getvalue())

    def test_scope_self_with_dir_still_only_hits_api_search(self):
        svc = self._fake_local({
            "/api/search": {"results": []},
            "/api/v2/admin/dashboard": {"libraries": []},
        })
        with mock.patch("sys.stdout", io.StringIO()):
            q.cmd_search(q.build_parser().parse_args(
                ["search", "水安全", "--scope", "self", "--dir", "2026年项目"]))
        self.assertIn("/api/search", svc.urls())
        self.assertIn("dir=2026%E5%B9%B4%E9%A1%B9%E7%9B%AE", svc.urls())
        self.assertNotIn("/api/v2/federated/search", svc.urls())

    def test_lib_filter_is_passed_as_owners_to_federated(self):
        # P1-4：--lib 时把目标作为 owners= 传给本机服务端定向，不再广播全院后客户端丢
        svc = self._fake_local({
            "/api/search": {"results": []},
            "/api/v2/federated/search": {"results": [], "libraries": []},
            "/api/v2/admin/dashboard": {"libraries": []},
        })
        with mock.patch("sys.stdout", io.StringIO()):
            q.cmd_search(q.build_parser().parse_args(["search", "水安全", "--lib", "李四"]))
        fed = [p for p, _ in svc.requests if p.startswith("/api/v2/federated/search")]
        self.assertTrue(fed)
        self.assertIn("owners=%E6%9D%8E%E5%9B%9B", fed[0])   # owners=李四

    def test_lib_filter_passed_to_local_search_for_scope_self(self):
        svc = self._fake_local({
            "/api/search": {"results": []},
            "/api/v2/admin/dashboard": {"libraries": []},
        })
        with mock.patch("sys.stdout", io.StringIO()):
            q.cmd_search(q.build_parser().parse_args(["search", "水安全", "--scope", "self", "--lib", "我的库"]))
        local_reqs = [p for p, _ in svc.requests if p.startswith("/api/search?")]
        self.assertTrue(local_reqs)
        self.assertIn("lib=%E6%88%91%E7%9A%84%E5%BA%93", local_reqs[0])   # lib=我的库


# ---------------------------------------------------------------- P2-5：DPAPI 编码兼容


class DPAPIMockedTests(_TempHome):
    """用 fake subprocess 模拟 PowerShell 的 ASCII 协议，不依赖真 PowerShell。"""

    @staticmethod
    def _fake_ascii_powershell(argv, input=None, capture_output=False, text=False,
                               timeout=None, encoding=None, errors=None, **_):
        script = argv[-1]
        if "Protect(" in script:
            plain = base64.b64decode(input.encode("ascii")).decode("utf-8")
            out = base64.b64encode(b"FAKE-PROTECT:" + plain.encode("utf-8")).decode("ascii")
        else:
            blob = base64.b64decode(input.encode("ascii"))
            plain = blob[len(b"FAKE-PROTECT:"):].decode("utf-8")
            out = base64.b64encode(plain.encode("utf-8")).decode("ascii")
        return subprocess.CompletedProcess(argv, returncode=0, stdout=out, stderr="")

    def test_round_trip_with_chinese_name_survives_ascii_channel(self):
        with mock.patch.object(q.subprocess, "run", self._fake_ascii_powershell):
            protected = q._dpapi_protect("张三丰的绑定记录")
            self.assertIsNotNone(protected)
            self.assertTrue(protected.isascii())           # 全程纯 ASCII，不依赖控制台代码页
            restored = q._dpapi_unprotect(protected)
        self.assertEqual("张三丰的绑定记录", restored)

    def test_powershell_invocation_flags(self):
        seen = []

        def spy(argv, **kw):
            seen.append(list(argv))
            return self._fake_ascii_powershell(argv, **kw)

        with mock.patch.object(q.subprocess, "run", spy):
            q._dpapi_protect("张三")
        argv = seen[0]
        self.assertEqual("powershell", argv[0])
        self.assertIn("-NoProfile", argv)
        self.assertIn("-NonInteractive", argv)
        self.assertIn("-ExecutionPolicy", argv)
        self.assertIn("Bypass", argv)

    def test_non_ascii_output_raises_inside_and_is_caught(self):
        def noisy(argv, **kw):   # 模拟真 PowerShell 输出被 GBK/cp1252 掺入非 ASCII → strict 解码炸
            raise UnicodeDecodeError("ascii", b"\xd6\xd0\xce\xc4", 0, 1, "ordinal not in range(128)")

        with mock.patch.object(q.subprocess, "run", noisy):
            self.assertIsNone(q._dpapi_protect("张三丰"))
            self.assertIsNone(q._dpapi_unprotect("AAAA"))

    def test_non_ascii_stdout_is_rejected_not_returned(self):
        def bad_proc(argv, **kw):
            return subprocess.CompletedProcess(argv, returncode=0, stdout="张三丰", stderr="")

        with mock.patch.object(q.subprocess, "run", bad_proc):
            self.assertIsNone(q._dpapi_protect("张三丰"))
            self.assertIsNone(q._dpapi_unprotect("AAAA"))

    def test_nonzero_returncode_is_rejected(self):
        def fail_proc(argv, **kw):
            return subprocess.CompletedProcess(argv, returncode=1, stdout="", stderr="boom")

        with mock.patch.object(q.subprocess, "run", fail_proc):
            self.assertIsNone(q._dpapi_protect("张三丰"))
            self.assertIsNone(q._dpapi_unprotect("AAAA"))

    def test_os_error_is_swallowed(self):
        def refuse(argv, **kw):
            raise OSError("powershell not found")

        with mock.patch.object(q.subprocess, "run", refuse):
            self.assertIsNone(q._dpapi_protect("张三丰"))
            self.assertIsNone(q._dpapi_unprotect("AAAA"))

    def test_save_failure_prints_fallback_hint_instead_of_crashing(self):
        def refuse(argv, **kw):
            raise OSError("no powershell")

        err = io.StringIO()
        with mock.patch.object(q.subprocess, "run", refuse), mock.patch("sys.stderr", err):
            path = q.save_skill_token("t" * 64, "张三丰", "")
        self.assertTrue(path.exists())          # 明文兜底仍在
        err_text = err.getvalue()
        if os.name == "nt":
            self.assertIn("DPAPI", err_text)
            self.assertIn("一次性激活码", err_text)

    def test_unwritable_disk_prints_hint_and_does_not_raise(self):
        err = io.StringIO()
        target = self.lanlib / "skill_token.json"
        # 把目标路径顶成一个目录，让 write_text 必然失败
        target.parent.mkdir(parents=True, exist_ok=True)
        target.mkdir()
        with mock.patch("sys.stderr", err):
            path = q.save_skill_token("t" * 64, "张三丰", "")
        self.assertIn("凭据保存失败", err.getvalue())
        self.assertIn("未保存状态", err.getvalue())
        self.assertEqual(target, path)


@unittest.skipUnless(os.name == "nt" and shutil.which("powershell"), "需要 Windows PowerShell")
class DPAPIRealPowerShellTests(_TempHome):
    def test_chinese_name_round_trips_through_real_powershell(self):
        secret = json.dumps({"token": "t" * 64, "username": "张三丰", "department": "规划一处"},
                            ensure_ascii=False)
        protected = q._dpapi_protect(secret)
        self.assertIsNotNone(protected, "DPAPI 保护失败")
        self.assertTrue(protected.isascii())
        restored = q._dpapi_unprotect(protected)
        self.assertEqual(secret, restored)

    def test_protect_is_deterministic_ascii_base64(self):
        protected = q._dpapi_protect("张三丰")
        self.assertIsNotNone(protected)
        base64.b64decode(protected)   # 必须是合法 Base64（skill_token.json 要存它）


# ---------------------------------------------------------------- P2-6：URL 校验 / SSL 加固


class RegistryUrlValidationTests(_TempHome):
    def test_scheme_and_host_whitelist(self):
        self.assertEqual("", q._registry_url_problem("https://hub.example:9000"))
        self.assertEqual("", q._registry_url_problem("http://127.0.0.1:8769"))
        self.assertNotEqual("", q._registry_url_problem("ftp://hub.example"))
        self.assertNotEqual("", q._registry_url_problem("http://"))            # 无主机
        self.assertNotEqual("", q._registry_url_problem("127.0.0.1:8769"))     # 忘写 scheme
        self.assertNotEqual("", q._registry_url_problem("javascript:alert(1)"))

    def test_registry_url_hard_exits_on_invalid_config(self):
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": "ftp://hub.example"}), \
                mock.patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as cm:
                q.registry_url()
        self.assertEqual(2, cm.exception.code)
        self.assertIn("http/https", err.getvalue())

    def test_registry_url_returns_valid_value(self):
        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": "https://hub.example:9000"}):
            self.assertEqual("https://hub.example:9000", q.registry_url())

    def test_registry_url_empty_stays_empty(self):
        self.assertEqual("", q.registry_url())

    def test_bind_rejects_invalid_registry_before_request(self):
        # P2-6：registry 非法时 registry_url 直接 SystemExit(2)，请求根本不会发出去
        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": "ftp://hub.example"}):
            with mock.patch("sys.stderr", io.StringIO()):
                with self.assertRaises(SystemExit) as cm:
                    q.cmd_bind(q.build_parser().parse_args(
                        ["bind", "--name", "张三", "--code", "123456"]))
        self.assertEqual(2, cm.exception.code)


class SslErrorNoSilentDowngradeTests(_TempHome):
    def test_fetch_libraries_aborts_on_ssl_error(self):
        err = io.StringIO()
        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": "http://127.0.0.1:1"}), \
                mock.patch.object(q, "_get_json", side_effect=ssl.SSLError("certificate verify failed")), \
                mock.patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as cm:
                q.fetch_libraries("张三")
        self.assertEqual(5, cm.exception.code)
        self.assertIn("证书校验失败", err.getvalue())

    def test_fetch_libraries_aborts_on_urlerror_wrapping_ssl_error(self):
        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": "http://127.0.0.1:1"}), \
                mock.patch.object(q, "_get_json",
                                  side_effect=urllib.error.URLError(ssl.SSLError("handshake"))), \
                mock.patch("sys.stderr", io.StringIO()):
            with self.assertRaises(SystemExit):
                q.fetch_libraries("张三")

    def test_fetch_libraries_still_degrades_to_cache_on_plain_network_error(self):
        # 对照：普通网络错误仍走原有缓存降级（SSLError 分支只是在其之前拦截）
        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": "http://127.0.0.1:1"}), \
                mock.patch.object(q, "_get_json", side_effect=OSError("conn refused")):
            libraries, source = q.fetch_libraries("张三")
        self.assertEqual([], libraries)
        self.assertIn(source, ("none", "cache+health"))

    def test_skill_whoami_aborts_on_ssl_error_instead_of_legacy(self):
        # skill_whoami 返回 None 会把 choose_channel 推进 legacy 模式——SSL 失败必须在此前拦截
        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": "http://127.0.0.1:1"}), \
                mock.patch.object(q, "_get_json", side_effect=ssl.SSLError("bad cert")), \
                mock.patch("sys.stderr", io.StringIO()):
            with self.assertRaises(SystemExit):
                q.skill_whoami()

    def test_hub_search_aborts_on_ssl_error_not_empty_results(self):
        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": "http://127.0.0.1:1"}), \
                mock.patch.object(q, "_get_json", side_effect=ssl.SSLError("bad cert")), \
                mock.patch("sys.stderr", io.StringIO()):
            with self.assertRaises(SystemExit):
                q.hub_skill_search("水安全")

    def test_choose_channel_never_falls_to_legacy_on_ssl_error(self):
        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": "http://127.0.0.1:1"}), \
                mock.patch.object(q, "local_available", lambda *a, **k: False), \
                mock.patch.object(q, "_get_json", side_effect=ssl.SSLError("bad cert")), \
                mock.patch("sys.stderr", io.StringIO()):
            with self.assertRaises(SystemExit):
                q.choose_channel()

    def test_bind_aborts_on_ssl_error(self):
        # P2-6：bind 的 HTTPS 证书失败 → 立即非 0 报错退出，不走「绑定失败」的通用降级分支
        svc = FakeService({"/api/v2/hub/skill/bind": {"ok": True}})
        self.addCleanup(svc.close)
        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": f"http://127.0.0.1:{svc.port}"}), \
                mock.patch.object(q, "_OPENER", _FakeOpener(ssl.SSLError("bad cert"))), \
                mock.patch("sys.stderr", io.StringIO()):
            with self.assertRaises(SystemExit):
                q.cmd_bind(q.build_parser().parse_args(["bind", "--name", "张三", "--code", "123456"]))
        self.assertEqual([], [p for p, _ in svc.requests])   # 请求根本没发出去


class _FakeOpener:
    """只会抛预置异常的假 opener（测 cmd_bind 的 SSL 分支）。"""

    def __init__(self, exc: Exception):
        self._exc = exc

    def open(self, *a, **k):
        raise self._exc


class HostPortPinningTests(_TempHome):
    def test_host_port_defaults_by_scheme(self):
        self.assertEqual(("1.2.3.4", 80), q._host_port("http://1.2.3.4/api"))
        self.assertEqual(("1.2.3.4", 443), q._host_port("https://1.2.3.4/api"))
        self.assertEqual(("hub.example", 8443), q._host_port("https://Hub.Example:8443/api"))
        self.assertEqual(("127.0.0.1", 9000), q._host_port("http://127.0.0.1:9000/"))

    def test_host_port_raises_on_garbage_port(self):
        with self.assertRaises(ValueError):
            q._host_port("http://host:notaport/")

    def _pin_config(self):
        q.save_config_patch({"registry": "https://hub.example:9000",
                             "hub_cert_sha256": "ab" * 32, "pin_scope": "hub"})

    def test_ssl_context_pins_by_host_and_port(self):
        self._pin_config()
        self.assertIsNotNone(q._ssl_context("https://hub.example:9000/api/x"))
        self.assertIsNone(q._ssl_context("https://hub.example:8443/api/x"))    # 同主机不同端口
        self.assertIsNone(q._ssl_context("https://other.example:9000/api/x"))  # 同端口不同主机

    def test_ssl_context_none_without_pin_config(self):
        self.assertIsNone(q._ssl_context("https://hub.example:9000/api/x"))


class _RedirectService:
    """带 302 的本地服务：/hop 跳到 expected_target 的 /final，并记录请求与令牌头。"""

    def __init__(self, target_port: int):
        self.requests: list[tuple[str, str]] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                token = str(self.headers.get("X-LanDoc-Skill-Token") or "")
                outer.requests.append((self.path, token))
                if self.path == "/hop":
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{self.server.expected_target}/final")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

            def log_message(self, *a):  # 静默
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.server.expected_target = target_port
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


class RedirectPolicyTests(_TempHome):
    def test_same_origin_redirect_without_token_is_followed(self):
        svc = _RedirectService(target_port=0)
        self.addCleanup(svc.close)
        svc.server.expected_target = svc.port     # 同 (主机, 端口)
        payload = q._get_json(f"http://127.0.0.1:{svc.port}/hop")
        self.assertTrue(payload["ok"])
        self.assertEqual(["/hop", "/final"], [p for p, _ in svc.requests])

    def test_tokened_request_never_follows_redirect(self):
        svc = _RedirectService(target_port=0)
        self.addCleanup(svc.close)
        svc.server.expected_target = svc.port     # 即使同源也不许带令牌跟过去
        with self.assertRaises(urllib.error.HTTPError):
            q._get_json(f"http://127.0.0.1:{svc.port}/hop",
                        headers={q.SKILL_TOKEN_HEADER: "readonly-token"})
        self.assertEqual(["/hop"], [p for p, _ in svc.requests])     # /final 没被请求
        self.assertEqual("readonly-token", svc.requests[0][1])

    def test_admin_tokened_request_never_follows_redirect(self):
        svc = _RedirectService(target_port=0)
        self.addCleanup(svc.close)
        svc.server.expected_target = svc.port
        with self.assertRaises(urllib.error.HTTPError):
            q._get_json(f"http://127.0.0.1:{svc.port}/hop",
                        headers={q.ADMIN_TOKEN_HEADER: "admin-token"})
        self.assertEqual(["/hop"], [p for p, _ in svc.requests])

    def test_cross_port_redirect_is_rejected(self):
        svc = _RedirectService(target_port=_unused_port())
        self.addCleanup(svc.close)
        with self.assertRaises(urllib.error.URLError) as cm:
            q._get_json(f"http://127.0.0.1:{svc.port}/hop")
        self.assertIn("跨端口", str(cm.exception))

    def test_cross_host_redirect_is_rejected(self):
        # 直接单测 _SameOriginRedirect 的判定：非令牌请求被引到另一主机 → 拒绝（URLError）
        svc = _RedirectService(target_port=_unused_port())
        self.addCleanup(svc.close)
        handler = q._SameOriginRedirect()
        req = urllib.request.Request(f"http://127.0.0.1:{svc.port}/hop")
        with self.assertRaises(urllib.error.URLError) as cm:
            handler.redirect_request(req, None, 302, "Found",
                                     {"Location": "http://evil.example:80/final"},
                                     "http://evil.example:80/final")
        self.assertIn("拒绝", str(cm.exception))

    def test_handler_allows_https_upgrade_same_origin(self):
        # 同 (主机, 端口) 的 http→https 升级仍然允许（原行为保留）
        handler = q._SameOriginRedirect()
        req = urllib.request.Request("http://hub.example:9000/x")
        result = handler.redirect_request(req, None, 302, "Found", {}, "https://hub.example:9000/x")
        self.assertIsNotNone(result)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
