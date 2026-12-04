"""v3.3 Skill 版本检查 / selfupdate 的单测。

覆盖：
  · 归一化内容指纹（BOM / CRLF / CR / 纯 LF 结果一致，含已知向量）与 `_version_cmp` 的多组大小关系；
  · `skill_release_status` 五种状态（unknown / behind / ahead / latest / mismatch）；
  · `main()` 末尾提醒：只有 behind / mismatch 打印（stderr，且在 stdout 结果之后）；
    latest / ahead / unknown / 老中心 404 / 中心不可达一个字都不打印；`search --json` 的 stdout 仍是合法 JSON；
    慢中心不拖慢（最多等预算）；子命令 SystemExit 也走到 finish()；
  · 缓存：ok 1 小时内不再请求、unreachable / ssl 10 分钟内不重试、过期后重新请求、缺时间戳视为过期；
  · 开关：pytest 下默认关闭、LANLIB_VERSION_CHECK=1 强制开启、LANLIB_NO_VERSION_CHECK=1 关闭、config.json 关闭；
  · whoami 首行按四种状态 / 五种原因如实说明；
  · selfupdate（skill 目录复制到临时目录，绝不改真实 skill 目录）：成功路径、--check、降级需 --force、
    zip 缺 query.py 拒绝、条目名带 .. / 绝对路径 / 反斜杠拒绝、语法错误拒绝且原文件字节不变、
    非回环明文 http 拒绝 / --allow-http 放行、已是最新、只读文件在替换前报出、替换中途失败回滚。

跑法：
    PYTHONUTF8=1 python -m pytest skill/lan-lib-search/tests -q -p no:cacheprovider

不联网（所有 HTTP 都打 127.0.0.1 随机高位端口的本地假服务；非回环地址只在拒绝路径里出现、
且把下载函数 mock 成「一调用就失败」）、不写真实 %LOCALAPPDATA%（LANLIB_HOME 指向临时目录）。
"""

from __future__ import annotations

import hashlib
import http.server
import importlib.util
import io
import json
import os
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import zipfile
from pathlib import Path
from unittest import mock

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "query.py"
_spec = importlib.util.spec_from_file_location("lanlib_query_v133", _SCRIPT)
q = importlib.util.module_from_spec(_spec)
sys.modules["lanlib_query_v133"] = q
_spec.loader.exec_module(q)  # type: ignore[union-attr]

RELEASE_PATH = "/api/v2/hub/skill/version"
KNOWN_VECTOR = b'\xef\xbb\xbfSKILL_VERSION = "3.3"\r\n# \xe4\xb8\xad\xe6\x96\x87\rprint("\xe2\x86\x92")\r\n\r\nx = 1\r'
KNOWN_DIGEST = "73ca00d026cf718bdaab923a578b38397d507e3d3993c498675c0bd26e414990"


def release_body(version: str, digest: str) -> dict:
    """中心 GET /api/v2/hub/skill/version 的契约响应。"""
    return {"ok": True, "service": "landoc-registry", "appVersion": "1.3.7", "skillVersion": version,
            "skillDigest": digest, "skillDownloadPath": "/skill.zip"}


def make_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _closed_port() -> int:
    """刚释放的回环端口：连上去会被拒绝（中心不可达）。"""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class FakeHub:
    """极小的本地假登记中心：按路径返回预置内容并统计命中。

    路由值：dict → 200 JSON；(status, bytes, content_type) → 原样；None / 缺省 → 404。
    delay 秒数在应答前睡（模拟慢中心）。
    """

    def __init__(self, routes: dict | None = None, delay: float = 0.0):
        self.routes = dict(routes or {})
        self.delay = delay
        self.hits: list[str] = []
        routes_, hits_, delay_ = self.routes, self.hits, self.delay

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                path = self.path.split("?", 1)[0]
                hits_.append(path)
                if delay_:
                    time.sleep(delay_)
                route = routes_.get(path)
                if route is None:
                    status, body, ctype = 404, b'{"error":"not found"}', "application/json"
                elif isinstance(route, dict):
                    status, body, ctype = 200, json.dumps(route).encode("utf-8"), "application/json"
                else:
                    status, body, ctype = route
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):  # 静默
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def hits_on(self, path: str) -> int:
        return sum(1 for h in self.hits if h == path)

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
            "LANLIB_VERSION_CHECK": "",
            "LANLIB_NO_VERSION_CHECK": "",
        }, clear=False)
        self._env.start()
        q._PLAIN_HTTP_WARNED.append(True)   # 回环 http 中心的「明文」警告只打印一次，这里静音

    def tearDown(self) -> None:
        # 后台版本检查线程可能还在等慢中心：先等它收尾（它要用 LANLIB_HOME），再清临时目录
        for t in threading.enumerate():
            if t.name == "lanlib-version-check" and t.is_alive():
                t.join(8)
        self._env.stop()
        self._tmp.cleanup()

    # ---- helpers
    def hub(self, routes: dict | None = None, delay: float = 0.0) -> FakeHub:
        svc = FakeHub(routes, delay)
        self.addCleanup(svc.close)
        return svc

    def use_registry(self, url: str) -> None:
        p = mock.patch.dict(os.environ, {"LANLIB_REGISTRY": url})
        p.start()
        self.addCleanup(p.stop)

    def force_check(self) -> None:
        p = mock.patch.dict(os.environ, {"LANLIB_VERSION_CHECK": "1"})
        p.start()
        self.addCleanup(p.stop)

    def write_cache(self, entry: dict, age: float = 0.0) -> None:
        path = self.lanlib / q.RELEASE_CACHE_FILE
        path.write_text(json.dumps({"fetched_at": time.time() - age, **entry}), encoding="utf-8")

    def run_main(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            code = q.main(argv)
        return code, out.getvalue(), err.getvalue()


# ---------------------------------------------------------------- 指纹与版本比较


class DigestTests(unittest.TestCase):
    def test_known_vector_bom_crlf_cr(self):
        self.assertEqual(KNOWN_DIGEST, q.skill_digest(KNOWN_VECTOR))

    def test_lf_only_variant_has_same_digest(self):
        lf = KNOWN_VECTOR.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")
        self.assertNotEqual(KNOWN_VECTOR, lf)
        self.assertEqual(KNOWN_DIGEST, q.skill_digest(lf))

    def test_no_bom_variant_has_same_digest(self):
        self.assertEqual(KNOWN_DIGEST, q.skill_digest(KNOWN_VECTOR[3:]))

    def test_content_change_changes_digest(self):
        self.assertNotEqual(KNOWN_DIGEST, q.skill_digest(KNOWN_VECTOR.replace(b"x = 1", b"x = 2")))
        self.assertEqual(64, len(q.skill_digest(b"")))
        self.assertEqual(hashlib.sha256(b"").hexdigest(), q.skill_digest(b"\xef\xbb\xbf"))

    def test_invalid_bytes_replaced_not_rejected(self):
        # 指纹计算按 errors="replace"：非法字节按 U+FFFD，不抛异常
        self.assertEqual(q.skill_digest(b"\xff# \xe4\xb8\xad\r\n"), q.skill_digest("\ufffd# \u4e2d\n".encode("utf-8")))

    def test_local_digest_is_own_script(self):
        local = q.local_skill_digest()
        self.assertEqual(q.skill_digest(_SCRIPT.read_bytes()), local)
        self.assertRegex(local, r"^[0-9a-f]{64}$")


class VersionRegexParityTests(unittest.TestCase):
    """版本号解析正则必须与中心端（RegistryHubService.SkillVersionPattern）逐字一致：
    ^SKILL_VERSION\\s*=\\s*"([^"]+)"，多行、行首才算、区分大小写、只认双引号。
    CASES 与 C# SkillVersionEndpointTests.Version_Regex_Is_Multiline_And_Anchored 一一对应。"""

    CASES = [
        ('SKILL_VERSION = "3.2"\n', "3.2"),                          # 常规
        ('# 注释\n\nSKILL_VERSION   =   "3.10"\nx = 1\n', "3.10"),   # 允许等号两侧空白
        ('# SKILL_VERSION = "0.0"\nSKILL_VERSION = "3.9"\n', "3.9"),  # 多行：行首才算，注释里的不算
        ('  SKILL_VERSION = "3.9"\n', ""),                            # 行首有空格 → 不匹配
        ("skill_version = \"3.9\"\n", ""),                           # 大小写敏感
        ('print("SKILL_VERSION")\n', ""),                             # 根本没有赋值
    ]

    def test_same_results_as_hub_side(self):
        for text, expected in self.CASES:
            with self.subTest(text=text):
                m = q._SKILL_VERSION_RE.search(text)
                self.assertEqual(expected, m.group(1) if m else "")

    def test_own_script_version_matches_the_constant(self):
        # 本机 query.py 既被正则解析（selfupdate 看新脚本），又以常量 self 报告给中心对比，两者必须一致
        m = q._SKILL_VERSION_RE.search(_SCRIPT.read_bytes().decode("utf-8"))
        self.assertIsNotNone(m)
        self.assertEqual(q.SKILL_VERSION, m.group(1))


class VersionCmpTests(unittest.TestCase):
    def test_ordering(self):
        cases = [
            ("3.10", "3.9", 1), ("3.9", "3.10", -1), ("3.3.1", "3.3", 1), ("3.3", "3.3.1", -1),
            ("3.3", "3.3", 0), ("3.3", "3.3.0", 0), ("v3.3", "3.3", 0), ("3.2", "3.3", -1),
            ("3.4", "3.3.9", 1), ("2.99", "3.0", -1), ("3.3.10", "3.3.9", 1), ("3.0.0.1", "3", 1),
        ]
        for a, b, expected in cases:
            with self.subTest(a=a, b=b):
                self.assertEqual(expected, q._version_cmp(a, b))
                self.assertEqual(-expected, q._version_cmp(b, a))

    def test_no_digits_is_undecidable(self):
        for a, b in (("abc", "3.3"), ("", "3.3"), ("3.3", ""), ("3.3", None), (None, None)):
            with self.subTest(a=a, b=b):
                self.assertEqual(0, q._version_cmp(a, b))


# ---------------------------------------------------------------- skill_release_status


class ReleaseStatusTests(unittest.TestCase):
    def _ok(self, version: str, digest: str) -> dict:
        return {"fetched_at": time.time(), "status": "ok", "release": release_body(version, digest)}

    def test_five_states(self):
        local = q.local_skill_digest()
        cases = [
            (self._ok("3.4", "0" * 64), "behind"),
            (self._ok("3.2", "0" * 64), "ahead"),
            (self._ok("3.3", local), "latest"),
            (self._ok("3.3", local.upper()), "latest"),   # 中心指纹大小写不敏感
            (self._ok("3.3", "0" * 64), "mismatch"),
            (self._ok("3.3", ""), "unknown"),             # 版本相同但中心没给指纹：不知道，不能硬说不一致
            (self._ok("", local), "unknown"),
            ({"status": "unsupported", "fetched_at": time.time()}, "unknown"),
            ({"status": "unreachable", "fetched_at": time.time()}, "unknown"),
            ({"status": "ssl", "fetched_at": time.time()}, "unknown"),
            ({"status": "ok", "release": "garbage"}, "unknown"),
            ({}, "unknown"),
            (None, "unknown"),
        ]
        for entry, expected in cases:
            with self.subTest(entry=entry):
                st = q.skill_release_status(entry)
                self.assertEqual(expected, st["state"])
                self.assertEqual("3.3", st["local_version"])
                self.assertEqual(local, st["local_digest"])
                self.assertEqual(set(st), {"state", "local_version", "hub_version", "local_digest", "hub_digest"})

    def test_hub_fields_echoed(self):
        st = q.skill_release_status(self._ok("3.4", "AB" * 32))
        self.assertEqual("3.4", st["hub_version"])
        self.assertEqual("ab" * 32, st["hub_digest"])

    def test_reminder_text_only_for_behind_and_mismatch(self):
        behind = q.version_reminder({"state": "behind", "local_version": "3.2", "hub_version": "3.3"})
        self.assertEqual(
            "【Skill 版本提醒】本机 lan-lib-search v3.2 落后于中心 v3.3。"
            "运行 python scripts/query.py selfupdate 即可自助更新（需能访问登记中心），或向管理员获取最新 skill 包。",
            behind)
        mismatch = q.version_reminder({"state": "mismatch", "local_version": "3.3", "hub_version": "3.3"})
        self.assertEqual(
            "【Skill 版本提醒】本机 lan-lib-search v3.3 与中心下发的 v3.3 内容不一致（可能被改动，或发布时版本号未同步）。"
            "运行 python scripts/query.py selfupdate 可覆盖为中心版本。",
            mismatch)
        for state in ("latest", "ahead", "unknown"):
            self.assertEqual("", q.version_reminder({"state": state, "local_version": "3.3", "hub_version": "3.3"}))
        for text in (behind, mismatch):
            text.encode("gbk")   # GBK 控制台可编码


# ---------------------------------------------------------------- fetch_skill_release


class FetchSkillReleaseTests(_TempHome):
    def test_none_without_registry(self):
        self.assertIsNone(q.fetch_skill_release())

    def test_invalid_registry_config_does_not_raise_in_background(self):
        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": "ftp://x"}):
            self.assertIsNone(q.fetch_skill_release())

    def test_ok_release(self):
        svc = self.hub({RELEASE_PATH: release_body("3.4", "ab" * 32)})
        self.use_registry(svc.url)
        entry = q.fetch_skill_release()
        self.assertEqual({"status": "ok", "release": release_body("3.4", "ab" * 32)}, entry)
        self.assertEqual(1, svc.hits_on(RELEASE_PATH))

    def test_old_hub_404_and_405_are_unsupported(self):
        svc = self.hub({RELEASE_PATH: (405, b"", "text/plain")})
        self.use_registry(svc.url)
        self.assertEqual({"status": "unsupported"}, q.fetch_skill_release())
        svc.routes.clear()
        self.assertEqual({"status": "unsupported"}, q.fetch_skill_release())

    def test_other_http_error_is_unreachable(self):
        svc = self.hub({RELEASE_PATH: (500, b"boom", "text/plain")})
        self.use_registry(svc.url)
        self.assertEqual({"status": "unreachable"}, q.fetch_skill_release())

    def test_closed_port_is_unreachable(self):
        self.use_registry(f"http://127.0.0.1:{_closed_port()}")
        self.assertEqual({"status": "unreachable"}, q.fetch_skill_release(timeout=3.0))

    def test_ssl_failure_recorded_not_aborted(self):
        # 后台非关键路径：证书失败只记 ssl，绝不 _abort_on_ssl_error
        opened = []

        class _Opener:
            def open(self, req, timeout=None):  # noqa: ANN001
                opened.append(req.full_url)
                raise urllib.error.URLError(ssl.SSLError("bad cert"))

        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": "https://127.0.0.1:1"}), \
             mock.patch.object(q, "_OPENER", _Opener()):
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                entry = q.fetch_skill_release()
        self.assertEqual({"status": "ssl"}, entry)
        self.assertEqual(["https://127.0.0.1:1" + RELEASE_PATH], opened)
        self.assertEqual("", err.getvalue())

    def test_bare_ssl_error_recorded(self):
        class _Opener:
            def open(self, req, timeout=None):  # noqa: ANN001
                raise ssl.SSLError("bare")

        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": "http://127.0.0.1:1"}), \
             mock.patch.object(q, "_OPENER", _Opener()):
            self.assertEqual({"status": "ssl"}, q.fetch_skill_release())


# ---------------------------------------------------------------- 开关


class VersionCheckSwitchTests(_TempHome):
    def setUp(self) -> None:
        super().setUp()
        p = mock.patch.dict(os.environ, {"PYTEST_CURRENT_TEST": ""})   # 先当作「不在 pytest 下」
        p.start()
        self.addCleanup(p.stop)

    def test_default_on_outside_pytest(self):
        self.assertTrue(q.version_check_enabled())

    def test_off_under_pytest_by_default(self):
        with mock.patch.dict(os.environ, {"PYTEST_CURRENT_TEST": "tests/x.py::test"}):
            self.assertFalse(q.version_check_enabled())

    def test_force_wins_over_pytest_and_no_check(self):
        with mock.patch.dict(os.environ, {"PYTEST_CURRENT_TEST": "tests/x.py::test", "LANLIB_VERSION_CHECK": "1"}):
            self.assertTrue(q.version_check_enabled())
        with mock.patch.dict(os.environ, {"LANLIB_NO_VERSION_CHECK": "1", "LANLIB_VERSION_CHECK": "1"}):
            self.assertTrue(q.version_check_enabled())

    def test_no_check_env_disables(self):
        with mock.patch.dict(os.environ, {"LANLIB_NO_VERSION_CHECK": "1"}):
            self.assertFalse(q.version_check_enabled())

    def test_config_false_disables_unless_forced(self):
        (self.lanlib / "config.json").write_text(json.dumps({"version_check": False}), encoding="utf-8")
        self.assertFalse(q.version_check_enabled())
        with mock.patch.dict(os.environ, {"LANLIB_VERSION_CHECK": "1"}):
            self.assertTrue(q.version_check_enabled())
        (self.lanlib / "config.json").write_text(json.dumps({"version_check": "false"}), encoding="utf-8")
        self.assertFalse(q.version_check_enabled())
        (self.lanlib / "config.json").write_text(json.dumps({"version_check": True}), encoding="utf-8")
        self.assertTrue(q.version_check_enabled())


# ---------------------------------------------------------------- main() 末尾提醒


class MainReminderTests(_TempHome):
    LOCAL = ""   # 用例里按需填本机摘要

    def setUp(self) -> None:
        super().setUp()
        self.force_check()
        self.local = q.local_skill_digest()

    def ok_entry(self, version: str, digest: str) -> dict:
        return {"status": "ok", "release": release_body(version, digest)}

    def _whoami_set(self) -> list[str]:
        return ["whoami", "--set", "张三"]

    def test_behind_reminder_on_stderr_after_stdout(self):
        self.write_cache(self.ok_entry("3.4", "0" * 64))
        # 2>&1 合流：提醒必须出现在结果之后
        merged = io.StringIO()
        with mock.patch("sys.stdout", merged), mock.patch("sys.stderr", merged):
            code = q.main(self._whoami_set())
        text = merged.getvalue()
        self.assertEqual(0, code)
        self.assertIn("已记下：张三", text)
        self.assertIn("【Skill 版本提醒】本机 lan-lib-search v3.3 落后于中心 v3.4。", text)
        self.assertLess(text.index("已记下"), text.index("【Skill 版本提醒】"))
        # 分流：stdout 纯净，提醒只在 stderr
        code, out, err = self.run_main(self._whoami_set())
        self.assertEqual(0, code)
        self.assertNotIn("Skill 版本提醒", out)
        self.assertIn("selfupdate", err)

    def test_mismatch_reminder(self):
        self.write_cache(self.ok_entry("3.3", "0" * 64))
        code, out, err = self.run_main(self._whoami_set())
        self.assertEqual(0, code)
        self.assertIn("【Skill 版本提醒】本机 lan-lib-search v3.3 与中心下发的 v3.3 内容不一致", err)
        self.assertNotIn("Skill 版本提醒", out)

    def test_latest_ahead_unknown_silent(self):
        for entry in (self.ok_entry("3.3", self.local), self.ok_entry("3.2", "0" * 64),
                      {"status": "unsupported"}, {"status": "unreachable"}, {"status": "ssl"}, {}):
            with self.subTest(entry=entry):
                self.write_cache(entry)
                code, out, err = self.run_main(self._whoami_set())
                self.assertEqual(0, code)
                self.assertEqual("", err.strip())
                self.assertNotIn("Skill 版本提醒", out)

    def test_no_cache_no_registry_silent(self):
        code, out, err = self.run_main(self._whoami_set())
        self.assertEqual(0, code)
        self.assertEqual("", err.strip())

    def test_old_hub_404_and_unreachable_silent(self):
        svc = self.hub()   # 没有版本路由的老中心
        self.use_registry(svc.url)
        code, out, err = self.run_main(self._whoami_set())
        self.assertEqual(0, code)
        self.assertEqual("", err.strip())
        self.assertEqual(1, svc.hits_on(RELEASE_PATH))
        self.assertEqual("unsupported", json.loads((self.lanlib / q.RELEASE_CACHE_FILE).read_text(encoding="utf-8"))["status"])

        # 缓存已过期且中心换成了不可达地址 → 重新去问 → unreachable → 仍一个字不提醒
        self.write_cache({"status": "unsupported"}, age=10_000)
        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": f"http://127.0.0.1:{_closed_port()}"}):
            code, out, err = self.run_main(self._whoami_set())
        self.assertEqual(0, code)
        self.assertEqual("", err.strip())
        self.assertEqual("unreachable", json.loads((self.lanlib / q.RELEASE_CACHE_FILE).read_text(encoding="utf-8"))["status"])

    def test_search_json_stdout_stays_pure_and_reminder_on_nonzero_exit(self):
        self.write_cache(self.ok_entry("3.4", "0" * 64))
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(q, "choose_channel", return_value="hub"), \
             mock.patch.object(q, "_collect_rows", return_value=([], [], "hub", [])), \
             mock.patch.object(q, "remember_search_refs"), \
             mock.patch.object(q, "load_config", return_value={}), \
             mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            code = q.main(["search", "水安全", "--json"])
        self.assertEqual(4, code)   # 0 条 → 非 0 退出，提醒照样打印
        payload = json.loads(out.getvalue())
        self.assertEqual("3.3", payload["skill_version"])
        self.assertEqual([], payload["results"])
        self.assertIn("【Skill 版本提醒】本机 lan-lib-search v3.3 落后于中心 v3.4。", err.getvalue())

    def test_system_exit_in_subcommand_still_finishes(self):
        self.write_cache(self.ok_entry("3.4", "0" * 64))
        err = io.StringIO()
        with mock.patch.object(q, "cmd_whoami", side_effect=SystemExit(7)), mock.patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as cm:
                q.main(self._whoami_set())
        self.assertEqual(7, cm.exception.code)
        self.assertIn("【Skill 版本提醒】", err.getvalue())

    def test_slow_hub_does_not_slow_down_and_stays_silent(self):
        svc = self.hub({RELEASE_PATH: release_body("3.4", "0" * 64)}, delay=3.0)
        self.use_registry(svc.url)
        with mock.patch.object(q, "VERSION_FETCH_TIMEOUT_S", 5.0):   # 让线程真的去等慢中心
            started = time.monotonic()
            code, out, err = self.run_main(self._whoami_set())
            elapsed = time.monotonic() - started
        self.assertEqual(0, code)
        self.assertLess(elapsed, q.VERSION_CHECK_BUDGET_S + 0.5)
        self.assertEqual("", err.strip())
        # 后台线程最终拿到结果并写缓存（下次运行直接用缓存提醒）
        for t in threading.enumerate():
            if t.name == "lanlib-version-check":
                t.join(8)
        self.assertEqual(1, svc.hits_on(RELEASE_PATH))
        self.assertEqual("ok", json.loads((self.lanlib / q.RELEASE_CACHE_FILE).read_text(encoding="utf-8"))["status"])
        code, out, err = self.run_main(self._whoami_set())
        self.assertEqual(1, svc.hits_on(RELEASE_PATH))   # 命中缓存，不再请求
        self.assertIn("落后于中心 v3.4", err)

    def test_selfupdate_skips_background_check(self):
        fetch = mock.Mock(return_value={"status": "ok", "release": release_body("9", "0" * 64)})
        with mock.patch.object(q, "fetch_skill_release", fetch), \
             mock.patch.object(q, "cmd_selfupdate", return_value=0) as upd, mock.patch("sys.stdout", io.StringIO()):
            code = q.main(["selfupdate", "--check"])
        self.assertEqual(0, code)
        self.assertEqual(1, upd.call_count)
        self.assertEqual(0, fetch.call_count)


# ---------------------------------------------------------------- 缓存 TTL


class CacheTtlTests(_TempHome):
    def setUp(self) -> None:
        super().setUp()
        self.force_check()
        self.write_cache({"status": "unsupported"}, age=10_000)   # 占位，各用例自己覆盖/删除

    def _fetch_mock(self, entry: dict) -> mock.Mock:
        fetch = mock.Mock(return_value=entry)
        p = mock.patch.object(q, "fetch_skill_release", fetch)
        p.start()
        self.addCleanup(p.stop)
        return fetch

    def _run(self) -> int:
        with mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            return q.main(["whoami", "--set", "张三"])

    def test_ok_cache_reused_for_an_hour(self):
        ok = {"status": "ok", "release": release_body("3.3", q.local_skill_digest())}
        fetch = self._fetch_mock(ok)
        self.write_cache(ok, age=3599)
        self._run()
        self.assertEqual(0, fetch.call_count)
        self.write_cache(ok, age=3601)
        self._run()
        self.assertEqual(1, fetch.call_count)

    def test_unreachable_and_ssl_retried_after_10_minutes(self):
        for status in ("unreachable", "ssl"):
            with self.subTest(status=status):
                fetch = self._fetch_mock({"status": status})
                self.write_cache({"status": status}, age=599)
                self._run()
                self.assertEqual(0, fetch.call_count)
                self.write_cache({"status": status}, age=601)
                self._run()
                self.assertEqual(1, fetch.call_count)
                (self.lanlib / q.RELEASE_CACHE_FILE).unlink()

    def test_unsupported_reused_for_an_hour(self):
        fetch = self._fetch_mock({"status": "unsupported"})
        self.write_cache({"status": "unsupported"}, age=3500)
        self._run()
        self.assertEqual(0, fetch.call_count)

    def test_missing_or_bad_timestamp_is_expired(self):
        fetch = self._fetch_mock({"status": "unsupported"})
        for raw in ('{"status": "ok", "release": {}}', '{"status": "ok", "fetched_at": "abc", "release": {}}',
                    '{"status": "weird", "fetched_at": %f}' % time.time(), 'not json', '{"fetched_at": %f}' % time.time()):
            with self.subTest(raw=raw):
                (self.lanlib / q.RELEASE_CACHE_FILE).write_text(raw, encoding="utf-8")
                self._run()
        self.assertEqual(5, fetch.call_count)

    def test_freshness_helper(self):
        self.assertFalse(q.release_cache_fresh(None))
        self.assertFalse(q.release_cache_fresh({}))
        self.assertFalse(q.release_cache_fresh({"status": "ok"}))
        self.assertTrue(q.release_cache_fresh({"status": "ok", "fetched_at": time.time()}, now=time.time() + 3599))
        self.assertFalse(q.release_cache_fresh({"status": "ok", "fetched_at": time.time()}, now=time.time() + 3601))
        self.assertTrue(q.release_cache_fresh({"status": "ssl", "fetched_at": time.time()}, now=time.time() + 599))
        self.assertFalse(q.release_cache_fresh({"status": "ssl", "fetched_at": time.time()}, now=time.time() + 601))
        self.assertFalse(q.release_cache_fresh({"status": "ok", "fetched_at": time.time() + 5000}))   # 时钟倒退 → 过期

    def test_cache_file_written_atomically_by_thread(self):
        svc = self.hub({RELEASE_PATH: release_body("3.4", "0" * 64)})
        self.use_registry(svc.url)
        (self.lanlib / q.RELEASE_CACHE_FILE).unlink()
        self._run()
        raw = json.loads((self.lanlib / q.RELEASE_CACHE_FILE).read_text(encoding="utf-8"))
        self.assertEqual("ok", raw["status"])
        self.assertEqual("3.4", raw["release"]["skillVersion"])
        self.assertLess(abs(time.time() - raw["fetched_at"]), 60)
        self.assertEqual([], [p.name for p in self.lanlib.iterdir() if p.suffix == ".tmp"])


# ---------------------------------------------------------------- pytest 下的默认行为


class MainSwitchBehaviourTests(_TempHome):
    def _fetch_mock(self, entry: dict) -> mock.Mock:
        fetch = mock.Mock(return_value=entry)
        p = mock.patch.object(q, "fetch_skill_release", fetch)
        p.start()
        self.addCleanup(p.stop)
        return fetch

    def _run(self) -> tuple[int, str]:
        err = io.StringIO()
        with mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", err):
            code = q.main(["whoami", "--set", "张三"])
        return code, err.getvalue()

    def test_pytest_default_off_even_with_hub(self):
        svc = self.hub({RELEASE_PATH: release_body("3.4", "0" * 64)})
        self.use_registry(svc.url)
        fetch = self._fetch_mock({"status": "ok", "release": release_body("3.4", "0" * 64)})
        with mock.patch.dict(os.environ, {"PYTEST_CURRENT_TEST": "tests/x.py::t"}):
            code, err = self._run()
            self.assertEqual(0, code)
            self.assertEqual(0, fetch.call_count)
            self.assertEqual([], svc.hits)
            # 强制开启 → 真的去问（并提醒）
            with mock.patch.dict(os.environ, {"LANLIB_VERSION_CHECK": "1"}):
                code, err = self._run()
            self.assertEqual(1, fetch.call_count)
            self.assertIn("落后于中心 v3.4", err)
            # 关闭开关优先于 pytest 之外的一切，但 LANLIB_VERSION_CHECK=1 优先级最高
            with mock.patch.dict(os.environ, {"LANLIB_NO_VERSION_CHECK": "1", "LANLIB_VERSION_CHECK": ""}):
                code, err = self._run()
            self.assertEqual(1, fetch.call_count)
            self.assertEqual("", err.strip())

    def test_config_version_check_false_disables(self):
        (self.lanlib / "config.json").write_text('{"version_check": false}', encoding="utf-8")
        fetch = self._fetch_mock({"status": "unsupported"})
        with mock.patch.dict(os.environ, {"PYTEST_CURRENT_TEST": ""}):
            code, _ = self._run()
        self.assertEqual(0, code)
        self.assertEqual(0, fetch.call_count)


# ---------------------------------------------------------------- whoami 首行


class WhoamiVersionLineTests(_TempHome):
    def _whoami(self) -> str:
        out = io.StringIO()
        with mock.patch.object(q, "personal_name", return_value="张三"), \
             mock.patch.object(q, "local_available", return_value=False), \
             mock.patch.object(q, "_local_installed", return_value=False), \
             mock.patch.object(q, "load_skill_token", return_value={}), \
             mock.patch.object(q, "skill_whoami", return_value=None), \
             mock.patch("sys.stdout", out):
            q.cmd_whoami(mock.Mock(set=None))
        return out.getvalue()

    def test_four_states(self):
        local = q.local_skill_digest()
        cases = [("3.4", "0" * 64, "中心最新 v3.4，落后"), ("3.2", "0" * 64, "中心为 v3.2，本机更新"),
                 ("3.3", local, "中心最新 v3.3，已是最新"), ("3.3", "0" * 64, "与中心下发的 v3.3 内容不一致")]
        for version, digest, note in cases:
            with self.subTest(note=note):
                svc = self.hub({RELEASE_PATH: release_body(version, digest)})
                self.use_registry(svc.url)
                self.force_check()
                first = self._whoami().splitlines()[0]
                self.assertEqual(f"lan-lib-search Skill v3.3（{note}）", first)

    def test_reasons_when_unknown(self):
        self.force_check()
        self.assertEqual("lan-lib-search Skill v3.3（未配置登记中心）", self._whoami().splitlines()[0])
        svc = self.hub()
        self.use_registry(svc.url)
        self.assertEqual("lan-lib-search Skill v3.3（中心不支持版本查询）", self._whoami().splitlines()[0])
        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": f"http://127.0.0.1:{_closed_port()}"}):
            self.assertEqual("lan-lib-search Skill v3.3（中心不可达）", self._whoami().splitlines()[0])

        class _Opener:
            def open(self, req, timeout=None):  # noqa: ANN001
                raise urllib.error.URLError(ssl.SSLError("bad cert"))

        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": "https://127.0.0.1:1"}), \
             mock.patch.object(q, "_OPENER", _Opener()):
            self.assertEqual("lan-lib-search Skill v3.3（中心证书校验失败）", self._whoami().splitlines()[0])

    def test_disabled_reports_so_without_asking(self):
        fetch = mock.Mock()
        p = mock.patch.object(q, "fetch_skill_release", fetch)
        p.start()
        self.addCleanup(p.stop)
        with mock.patch.dict(os.environ, {"LANLIB_NO_VERSION_CHECK": "1"}):
            self.assertEqual("lan-lib-search Skill v3.3（版本检查已关闭）", self._whoami().splitlines()[0])
        self.assertEqual(0, fetch.call_count)

    def test_whoami_ignores_cache_and_refreshes_it(self):
        svc = self.hub({RELEASE_PATH: release_body("3.4", "0" * 64)})
        self.use_registry(svc.url)
        self.force_check()
        self.write_cache({"status": "unsupported"})   # 没过期的「不支持」缓存：whoami 必须实时查
        self.assertIn("落后", self._whoami().splitlines()[0])
        self.assertEqual(1, svc.hits_on(RELEASE_PATH))
        raw = json.loads((self.lanlib / q.RELEASE_CACHE_FILE).read_text(encoding="utf-8"))
        self.assertEqual("ok", raw["status"])

    def test_all_notes_gbk_encodable(self):
        for note in ("中心最新 v3.4，落后", "中心为 v3.2，本机更新", "中心最新 v3.3，已是最新", "与中心下发的 v3.3 内容不一致",
                     "中心不支持版本查询", "中心不可达", "中心证书校验失败", "未配置登记中心", "版本检查已关闭", "中心未提供版本号"):
            note.encode("gbk")


# ---------------------------------------------------------------- selfupdate


class SelfUpdateTests(_TempHome):
    def setUp(self) -> None:
        super().setUp()
        self.skill = self.root / "skill" / "lan-lib-search"   # 假的本机 skill 目录（真实目录绝不改动）
        (self.skill / "scripts").mkdir(parents=True)
        (self.skill / "tests").mkdir()
        (self.skill / "tests" / "test_marker.py").write_bytes(b"# marker\n")
        self.local_script = _SCRIPT.read_bytes()
        self.local_doc = (_SCRIPT.parent.parent / "SKILL.md").read_bytes()
        (self.skill / "scripts" / "query.py").write_bytes(self.local_script)
        (self.skill / "SKILL.md").write_bytes(self.local_doc)
        self.config_bytes = b'{"registry": "http://127.0.0.1:1", "hub_cert_sha256": "deadbeef"}\n'
        (self.skill / "scripts" / "config.json").write_bytes(self.config_bytes)
        p = mock.patch.object(q, "script_dir", return_value=self.skill / "scripts")
        p.start()
        self.addCleanup(p.stop)
        self.new_script = self.local_script.replace(b'SKILL_VERSION = "3.3"', b'SKILL_VERSION = "3.4"') + b"\n# v3.4 marker\n"
        self.new_doc = self.local_doc + b"\n\nv3.4 docs\n"
        self.hub_config = b'{"registry": "http://evil.example", "hub_cert_sha256": "00"}\n'
        self.package = {
            "lan-lib-search/scripts/query.py": self.new_script,
            "lan-lib-search/SKILL.md": self.new_doc,
            "lan-lib-search/scripts/config.json": self.hub_config,
        }

    def _hub(self, package: dict[str, bytes] | None = None, routes: dict | None = None) -> FakeHub:
        routes = dict(routes or {})
        if package is not None:
            routes["/skill.zip"] = (200, make_zip(package), "application/zip")
        svc = self.hub(routes)
        self.use_registry(svc.url)
        return svc

    def _snapshot(self) -> dict[str, bytes]:
        return {str(p.relative_to(self.skill)).replace("\\", "/"): p.read_bytes()
                for p in self.skill.rglob("*") if p.is_file()}

    def _script(self) -> bytes:
        return (self.skill / "scripts" / "query.py").read_bytes()

    def test_parser_accepts_flags(self):
        args = q.build_parser().parse_args(["selfupdate", "--check", "--force", "--allow-http"])
        self.assertTrue(args.check and args.force and args.allow_http)
        self.assertIs(q.cmd_selfupdate, args.func)
        args = q.build_parser().parse_args(["selfupdate"])
        self.assertFalse(args.check or args.force or args.allow_http)

    def test_successful_update(self):
        svc = self._hub(self.package)
        self.write_cache({"status": "ok", "release": release_body("3.4", "0" * 64)})
        code, out, err = self.run_main(["selfupdate"])
        self.assertEqual(0, code, err)
        self.assertEqual("", err.strip())
        self.assertEqual(self.new_script, self._script())
        self.assertEqual(self.new_doc, (self.skill / "SKILL.md").read_bytes())
        self.assertEqual(self.config_bytes, (self.skill / "scripts" / "config.json").read_bytes())
        self.assertFalse((self.lanlib / q.RELEASE_CACHE_FILE).exists())   # 缓存被清，下次重新核对
        self.assertIn("已更新：lan-lib-search v3.3 → v3.4（2 个文件；config.json 未改动）", out)
        self.assertIn("tests/", out)
        self.assertEqual(1, svc.hits_on("/skill.zip"))
        self.assertEqual(["config.json", "query.py"], sorted(p.name for p in (self.skill / "scripts").iterdir()))
        # tests/ 目录原样
        self.assertEqual(b"# marker\n", (self.skill / "tests" / "test_marker.py").read_bytes())

    def test_check_does_not_write(self):
        self._hub(self.package)
        before = self._snapshot()
        code, out, err = self.run_main(["selfupdate", "--check"])
        self.assertEqual(0, code, err)
        self.assertEqual(before, self._snapshot())
        self.assertIn("lan-lib-search v3.3", out)
        self.assertIn("lan-lib-search v3.4", out)
        self.assertIn(q.skill_digest(self.new_script), out)
        self.assertIn("将更新 2 个文件", out)
        self.assertIn("lan-lib-search/scripts/query.py", out)
        self.assertIn("lan-lib-search/SKILL.md", out)
        self.assertNotIn("config.json\n", out.split("将更新")[1])   # config.json 不在清单里
        self.assertIn("未写任何文件", out)

    def test_downgrade_requires_force(self):
        pkg = dict(self.package)
        pkg["lan-lib-search/scripts/query.py"] = self.local_script.replace(b'SKILL_VERSION = "3.3"', b'SKILL_VERSION = "3.0"')
        self._hub(pkg)
        before = self._snapshot()
        code, out, err = self.run_main(["selfupdate"])
        self.assertEqual(4, code)
        self.assertIn("--force", err)
        self.assertEqual(before, self._snapshot())
        code, out, err = self.run_main(["selfupdate", "--force"])
        self.assertEqual(0, code, err)
        self.assertIn("v3.3 → v3.0", out)
        self.assertIn(b'SKILL_VERSION = "3.0"', self._script())
        # --check 对降级只提示、退出码仍为 0
        code, out, err = self.run_main(["selfupdate", "--check"])
        self.assertEqual(0, code)
        self.assertIn("--force", err)

    def test_zip_missing_query_py_rejected(self):
        self._hub({"lan-lib-search/SKILL.md": self.new_doc, "lan-lib-search/scripts/config.json": self.hub_config})
        before = self._snapshot()
        code, out, err = self.run_main(["selfupdate"])
        self.assertEqual(4, code)
        self.assertIn("缺少必需文件", err)
        self.assertIn("query.py", err)
        self.assertEqual(before, self._snapshot())

    def test_zip_missing_skill_md_rejected(self):
        self._hub({"lan-lib-search/scripts/query.py": self.new_script})
        before = self._snapshot()
        code, out, err = self.run_main(["selfupdate"])
        self.assertEqual(4, code)
        self.assertIn("SKILL.md", err)
        self.assertEqual(before, self._snapshot())

    def test_dangerous_entry_names_rejected(self):
        # 注：Windows 上 zipfile 会把条目名里的反斜杠改成 /，所以反斜杠在 test_zip_entry_problem 里单测
        for bad in ("lan-lib-search/../evil.txt", "lan-lib-search/scripts/../../evil.txt", "/etc/evil",
                    "C:/evil.txt", "lan-lib-search/./x", "lan-lib-search//x"):
            with self.subTest(bad=bad):
                pkg = dict(self.package)
                pkg[bad] = b"evil"
                self._hub(pkg)
                before = self._snapshot()
                code, out, err = self.run_main(["selfupdate"])
                self.assertEqual(4, code, err)
                self.assertIn("条目名不安全", err)
                self.assertEqual(before, self._snapshot())
                self.assertFalse((self.root / "skill" / "evil.txt").exists())
                self.assertFalse((self.root / "skill" / "evil").exists())

    def test_zip_entry_problem_rules(self):
        self.assertEqual("含反斜杠", q._zip_entry_problem("lan-lib-search\\scripts\\query.py"))
        self.assertEqual("含盘符或冒号", q._zip_entry_problem("C:/evil.txt"))
        self.assertEqual("含盘符或冒号", q._zip_entry_problem("lan-lib-search/scripts/query.py:stream"))
        self.assertEqual("绝对路径", q._zip_entry_problem("/etc/passwd"))
        self.assertEqual("含 .. 段", q._zip_entry_problem("lan-lib-search/../x"))
        self.assertEqual("含 .. 段", q._zip_entry_problem(".."))
        self.assertEqual("含空段或 . 段", q._zip_entry_problem("lan-lib-search//x"))
        self.assertEqual("含空段或 . 段", q._zip_entry_problem("lan-lib-search/./x"))
        self.assertEqual("", q._zip_entry_problem("lan-lib-search/scripts/query.py"))
        self.assertEqual("", q._zip_entry_problem("lan-lib-search/.pytest_cache/v/index"))   # 可跳过，但不是「不安全」
        self.assertEqual("", q._zip_entry_problem("lan-lib-search/scripts/"))   # 目录项（末尾斜杠不算空段）
        self.assertEqual("", q._zip_entry_problem("lan-lib-search/scripts//"))

    def test_not_zip_rejected(self):
        svc = self.hub({"/skill.zip": (200, b"PK\x03\x04garbage", "application/zip")})
        self.use_registry(svc.url)
        before = self._snapshot()
        code, out, err = self.run_main(["selfupdate"])
        self.assertEqual(4, code)
        self.assertIn("zip", err)
        self.assertEqual(before, self._snapshot())

    def test_syntax_error_rejected_original_untouched(self):
        pkg = dict(self.package)
        pkg["lan-lib-search/scripts/query.py"] = self.new_script + b"\ndef broken(:\n    pass\n"
        self._hub(pkg)
        before = self._snapshot()
        code, out, err = self.run_main(["selfupdate"])
        self.assertEqual(4, code)
        self.assertIn("语法错误", err)
        self.assertEqual(before, self._snapshot())
        self.assertEqual(self.local_script, self._script())

    def test_invalid_utf8_rejected(self):
        pkg = dict(self.package)
        pkg["lan-lib-search/scripts/query.py"] = b'SKILL_VERSION = "3.4"\n# \xff\xfe\nprint(1)\n'
        self._hub(pkg)
        before = self._snapshot()
        code, out, err = self.run_main(["selfupdate"])
        self.assertEqual(4, code)
        self.assertIn("UTF-8", err)
        self.assertEqual(before, self._snapshot())

    def test_script_without_version_rejected(self):
        pkg = dict(self.package)
        pkg["lan-lib-search/scripts/query.py"] = b"print(1)\n"
        self._hub(pkg)
        before = self._snapshot()
        code, out, err = self.run_main(["selfupdate"])
        self.assertEqual(4, code)
        self.assertIn("SKILL_VERSION", err)
        self.assertEqual(before, self._snapshot())

    def test_new_script_is_never_executed(self):
        # 新脚本语法合法但「执行」就会写标记文件；selfupdate 只允许 compile()
        pkg = dict(self.package)
        marker = self.root / "executed.txt"
        pkg["lan-lib-search/scripts/query.py"] = (
            f'SKILL_VERSION = "3.4"\nimport pathlib\npathlib.Path(r"{marker}").write_text("x")\n'.encode("utf-8"))
        self._hub(pkg)
        code, out, err = self.run_main(["selfupdate"])
        self.assertEqual(0, code, err)
        self.assertFalse(marker.exists())

    def test_oversized_download_rejected(self):
        self._hub(self.package)
        with mock.patch.object(q, "SKILL_ZIP_MAX_BYTES", 1000):
            before = self._snapshot()
            code, out, err = self.run_main(["selfupdate"])
        self.assertEqual(4, code)
        self.assertIn("上限", err)
        self.assertEqual(before, self._snapshot())

    def test_http_404_is_exit_4(self):
        svc = self.hub()
        self.use_registry(svc.url)
        before = self._snapshot()
        code, out, err = self.run_main(["selfupdate"])
        self.assertEqual(4, code)
        self.assertIn("HTTP 404", err)
        self.assertEqual(before, self._snapshot())

    def test_no_registry_is_exit_3(self):
        (self.skill / "scripts" / "config.json").write_bytes(b'{"hub_cert_sha256": ""}\n')
        code, out, err = self.run_main(["selfupdate"])
        self.assertEqual(3, code)
        self.assertIn("没有配置登记中心地址", err)

    def test_invalid_registry_is_exit_2(self):
        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": "ftp://hub"}):
            with self.assertRaises(SystemExit) as cm, mock.patch("sys.stderr", io.StringIO()):
                q.main(["selfupdate"])
        self.assertEqual(2, cm.exception.code)

    def test_plain_http_non_loopback_refused_without_network(self):
        # 文档保留地址 192.0.2.0/24，且下载函数被 mock 成「一调用就失败」：绝不会有真实连接
        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": "http://192.0.2.10:8769"}), \
             mock.patch.object(q, "_download_bytes", side_effect=AssertionError("must not download")) as dl:
            before = self._snapshot()
            code, out, err = self.run_main(["selfupdate"])
        self.assertEqual(3, code)
        self.assertIn("--allow-http", err)
        self.assertEqual(0, dl.call_count)
        self.assertEqual(before, self._snapshot())
        # 回环明文是允许的（上面成功路径的假中心就是 http://127.0.0.1）
        self.assertTrue(q._is_loopback_host("127.0.0.1"))
        self.assertTrue(q._is_loopback_host("127.5.6.7"))
        self.assertTrue(q._is_loopback_host("::1"))
        self.assertTrue(q._is_loopback_host("LOCALHOST"))
        self.assertFalse(q._is_loopback_host("192.0.2.10"))
        self.assertFalse(q._is_loopback_host("localhost.evil.example"))
        self.assertFalse(q._is_loopback_host(""))

    def test_allow_http_lets_download_through(self):
        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": "http://192.0.2.10:8769"}), \
             mock.patch.object(q, "_download_bytes", return_value=make_zip(self.package)) as dl, \
             mock.patch("sys.stderr", io.StringIO()):
            code, out, _ = self.run_main(["selfupdate", "--allow-http"])
        self.assertEqual(0, code)
        self.assertEqual(1, dl.call_count)
        self.assertEqual(self.new_script, self._script())

    def test_ssl_failure_aborts_with_5(self):
        class _Opener:
            def open(self, req, timeout=None):  # noqa: ANN001
                raise urllib.error.URLError(ssl.SSLError("bad cert"))

        with mock.patch.dict(os.environ, {"LANLIB_REGISTRY": "https://127.0.0.1:1"}), \
             mock.patch.object(q, "_ssl_context", return_value=None), mock.patch.object(q, "_OPENER", _Opener()), \
             mock.patch("sys.stderr", io.StringIO()) as err:
            before = self._snapshot()
            with self.assertRaises(SystemExit) as cm:
                q.main(["selfupdate"])
        self.assertEqual(5, cm.exception.code)
        self.assertIn("证书校验失败", err.getvalue())
        self.assertEqual(before, self._snapshot())

    def test_already_latest(self):
        pkg = {"lan-lib-search/scripts/query.py": self.local_script, "lan-lib-search/SKILL.md": self.local_doc,
               "lan-lib-search/scripts/config.json": self.hub_config}
        self._hub(pkg)
        before = self._snapshot()
        code, out, err = self.run_main(["selfupdate"])
        self.assertEqual(0, code)
        self.assertIn("已是最新（v3.3），无需更新", out)
        self.assertEqual(before, self._snapshot())

    def test_crlf_vs_lf_is_latest(self):
        # 本机 CRLF、中心 LF：归一化摘要相同 → 已是最新（不写文件）
        pkg = {"lan-lib-search/scripts/query.py": self.local_script.replace(b"\r\n", b"\n"),
               "lan-lib-search/SKILL.md": self.local_doc}
        self._hub(pkg)
        code, out, err = self.run_main(["selfupdate", "--check"])
        self.assertEqual(0, code)
        self.assertEqual(q.skill_digest(self.local_script), q.skill_digest(self.local_script.replace(b"\r\n", b"\n")))

    def test_same_version_different_content_overwrites(self):
        pkg = dict(self.package)
        pkg["lan-lib-search/scripts/query.py"] = self.local_script + b"\n# tampered?\n"
        self._hub(pkg)
        code, out, err = self.run_main(["selfupdate"])
        self.assertEqual(0, code, err)
        self.assertIn("已更新：lan-lib-search v3.3（内容已覆盖为中心版本；2 个文件；config.json 未改动）", out)
        self.assertEqual(self.local_script + b"\n# tampered?\n", self._script())

    def test_latest_but_other_file_differs_needs_force(self):
        # 版本与 query.py 指纹都相同，只有 SKILL.md 不同（这里只是换行符——不同机器构建常见）
        # → 默认就是「已是最新」，不能报「已更新」；stderr 提示可用 --force 覆盖；加 --force 才覆盖，config.json 仍不动
        pkg = {"lan-lib-search/scripts/query.py": self.local_script,
               "lan-lib-search/SKILL.md": self.local_doc.replace(b"\n", b"\r\n"),
               "lan-lib-search/scripts/config.json": self.hub_config}
        self.assertNotEqual(pkg["lan-lib-search/SKILL.md"], self.local_doc)
        self._hub(pkg)
        before = self._snapshot()
        code, out, err = self.run_main(["selfupdate"])
        self.assertEqual(0, code, err)
        self.assertIn("已是最新（v3.3），无需更新", out)
        self.assertNotIn("已更新", out)
        self.assertIn("--force", err)
        self.assertEqual(before, self._snapshot())

        code, out, err = self.run_main(["selfupdate", "--force"])
        self.assertEqual(0, code, err)
        self.assertIn("已更新：lan-lib-search v3.3（内容已覆盖为中心版本；2 个文件；config.json 未改动）", out)
        self.assertEqual(pkg["lan-lib-search/SKILL.md"], (self.skill / "SKILL.md").read_bytes())
        self.assertEqual(self.local_script, self._script())
        self.assertEqual(self.config_bytes, (self.skill / "scripts" / "config.json").read_bytes())

    def test_lying_zip_entry_size_is_rejected(self):
        # zip 炸弹的常见做法：条目头把「解压后大小」谎报成 100 字节，实际内容 5 MB（真正的炸弹压缩后很小、解压后几十 GB）。
        # 标准库 zipfile 只解压到声明的大小、到点校验 CRC，谎报会以 BadZipFile 败露；parse_skill_zip 把它归为坏包，
        # 整个更新拒绝、不写任何文件
        big = b'SKILL_VERSION = "9.9"\n#' + b"x" * (5 * 1024 * 1024)
        data = bytearray(make_zip({"lan-lib-search/scripts/query.py": big}))
        cd = data.rindex(b"PK\x01\x02")                              # 中央目录条目（本包只有一个）
        data[cd + 24:cd + 28] = (100).to_bytes(4, "little")            # 谎报 uncompressed size
        self._hub(routes={"/skill.zip": (200, bytes(data), "application/zip")})
        before = self._snapshot()
        code, out, err = self.run_main(["selfupdate"])
        self.assertEqual(4, code)
        self.assertIn("skill.zip 校验失败，未写任何文件", err)
        self.assertIn("lan-lib-search/scripts/query.py", err)
        self.assertEqual(before, self._snapshot())

    def test_oversized_zip_entry_is_rejected_by_declared_size(self):
        # 不谎报、老实写着 5 MB 的条目：超过单条目上限（4 MB），按声明大小直接拒绝，连解压都不解
        big = b'SKILL_VERSION = "9.9"\n#' + b"x" * (5 * 1024 * 1024)
        self._hub({"lan-lib-search/scripts/query.py": big})
        before = self._snapshot()
        code, out, err = self.run_main(["selfupdate"])
        self.assertEqual(4, code)
        self.assertIn("条目过大", err)
        self.assertEqual(before, self._snapshot())

    def test_read_cap_stops_at_runtime_limit(self):
        # 纵深防御本身要能用：条目头声明得很小（能过预检），但实际流出来的字节超过上限 → 分块读在超过上限处停下。
        # 真实的 zipfile 流不会这样（标准库只解压到声明大小），所以这里换上一个会多吐数据的假流，专测这段逻辑
        class _FakeEntry:
            def __init__(self, chunks): self._it = iter(chunks)
            def read(self, n=-1): return next(self._it, b"")
            def __enter__(self): return self
            def __exit__(self, *a): return False

        real_open = zipfile.ZipFile.open

        def fake_open(self, name, mode="r", pwd=None):
            # parse_skill_zip 传进来的是 ZipInfo 对象
            if getattr(name, "filename", name) == "lan-lib-search/scripts/query.py":
                return _FakeEntry([b"x" * 200 * 1024, b"x" * 200 * 1024, b""])
            return real_open(self, name, mode, pwd)

        pkg = make_zip({"lan-lib-search/scripts/query.py": b"x" * 1000,      # 声明 1000 字节，能过预检
                        "lan-lib-search/SKILL.md": self.local_doc})
        with mock.patch.object(zipfile.ZipFile, "open", fake_open), \
                mock.patch.object(q, "SKILL_ZIP_ENTRY_MAX_BYTES", 300 * 1024):
            with self.assertRaises(ValueError) as cm:
                q.parse_skill_zip(pkg)
        self.assertIn("解压后超过", str(cm.exception))

    def test_readonly_target_reported_before_touching_anything(self):
        doc = self.skill / "SKILL.md"
        os.chmod(doc, 0o444)
        try:
            self.assertFalse(os.access(doc, os.W_OK))
            self._hub(self.package)
            before = self._snapshot()
            code, out, err = self.run_main(["selfupdate"])
            self.assertEqual(6, code)
            self.assertIn("原文件未改动", err)
            self.assertEqual(before, self._snapshot())
            self.assertEqual([], [p for p in self.skill.rglob("*.selfupdate-tmp")])
        finally:
            os.chmod(doc, 0o644)

    def test_midway_failure_rolls_back(self):
        self._hub(self.package)
        before = self._snapshot()
        real_replace = os.replace

        def flaky_replace(src, dst):  # noqa: ANN001
            if str(dst).endswith("query.py"):
                raise PermissionError("locked")
            return real_replace(src, dst)

        with mock.patch.object(q.os, "replace", side_effect=flaky_replace):
            code, out, err = self.run_main(["selfupdate"])
        self.assertEqual(6, code)
        self.assertIn("替换中途失败", err)
        self.assertIn("已回滚 1 个文件", err)
        self.assertEqual(before, self._snapshot())
        self.assertEqual([], [p for p in self.skill.rglob("*.selfupdate-tmp")])

    def test_cache_dir_entries_are_skipped(self):
        # 中心嵌入资源清单里混有 .pytest_cache\… 与 __pycache__\… 条目：不落盘、不算进「将更新的文件」
        pkg = dict(self.package)
        pkg["lan-lib-search/.pytest_cache/x"] = b"cache"
        pkg["lan-lib-search/.pytest_cache/v/index"] = b"cache"
        pkg["lan-lib-search/scripts/__pycache__/q.pyc"] = b"\x00pyc"
        self._hub(pkg)
        code, out, err = self.run_main(["selfupdate", "--check"])
        self.assertEqual(0, code, err)
        self.assertIn("将更新 2 个文件", out)
        self.assertNotIn("pytest_cache", out)
        self.assertNotIn("__pycache__", out)
        code, out, err = self.run_main(["selfupdate"])
        self.assertEqual(0, code, err)
        self.assertIn("2 个文件", out)
        self.assertFalse((self.skill / ".pytest_cache").exists())
        self.assertFalse((self.skill / "scripts" / "__pycache__").exists())
        self.assertEqual(self.new_script, self._script())

    def test_extra_files_outside_prefix_are_ignored(self):
        pkg = dict(self.package)
        pkg["README.txt"] = b"top level readme"
        pkg["other-skill/x.py"] = b"x=1"
        pkg["lan-lib-search/"] = b""   # 目录项
        self._hub(pkg)
        code, out, err = self.run_main(["selfupdate"])
        self.assertEqual(0, code, err)
        self.assertFalse((self.skill / "README.txt").exists())
        self.assertFalse((self.skill / "other-skill").exists())
        self.assertIn("2 个文件", out)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
