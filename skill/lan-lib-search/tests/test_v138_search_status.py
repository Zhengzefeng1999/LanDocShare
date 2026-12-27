"""隔离验证调用结果、应答统计、身份选择和直连等待时间。"""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

script = Path(__file__).resolve().parents[1] / "scripts" / "query.py"
spec = importlib.util.spec_from_file_location("search_status", script)
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)


class StatusTests(unittest.TestCase):
    def setUp(self):
        ctx = contextlib.ExitStack()
        self.addCleanup(ctx.close)
        root = ctx.enter_context(tempfile.TemporaryDirectory())
        ctx.enter_context(patch.dict(os.environ, LANLIB_HOME=root, LANDOC_HOME=root,
                                     LANLIB_NO_VERSION_CHECK="1", LANLIB_REGISTRY="http://localhost:1234"))
        ctx.enter_context(patch("socket.socket.connect", side_effect=AssertionError("unexpected network")))
        self.identity = ctx.enter_context(patch.object(q, "skill_whoami", return_value={
            "ok": True, "username": "Demo", "authMode": "StaticIp"}))
        self.desktop = ctx.enter_context(patch.object(q, "local_available", return_value=False))
        self.get = ctx.enter_context(patch.object(q, "_get_json"))
        self.libs = [{"name": "Demo1", "online": True}, {"name": "Demo2", "online": True}]

    def cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = q.main(list(args))
        return code, out.getvalue()

    def hub(self, payload, text=False):
        self.get.side_effect = [{"libraries": self.libs}, payload]
        args = ["search", "示例"]
        code, out = self.cli(*args) if text else self.cli(*args, "--json")
        return out if text else json.loads(out)

    def test_two_answers_without_hits(self):
        payload = dict(librariesQueried=2, librariesAnswered=2, results=[])
        data = self.hub(payload)
        self.assertEqual((2, 2, True), (data["libraries"], data["answered"], data["complete"]))
        self.assertIn("已查完本次选定的 2 个节点", self.hub(payload, True))

    def test_partial_with_hits_and_failure_does_not_blame_peer(self):
        payload = dict(librariesQueried=2, librariesAnswered=1, requestId="example",
                       results=[dict(title="示例", lib_owner="Demo1", file="demo.txt", snippet="test")],
                       failures=[dict(errorType="auth", libKey="lib-test")])
        data = self.hub(payload)
        self.assertEqual(("partial", "example"), (data["status"], data["request_id"]))
        text = self.hub(payload, True)
        self.assertIn("身份验证", text)
        self.assertNotIn("未登记", text)
        self.assertNotIn("Demo2", text)

    def test_empty_and_unreachable_are_distinct(self):
        payload = dict(librariesQueried=2, librariesAnswered=0, unreachable=["A", "B"], results=[])
        data = self.hub(payload)
        self.assertFalse(data["complete"])
        self.assertEqual(len(data["failures"]), 2)
        self.assertNotIn("没有找到", self.hub(payload, True))

    def test_missing_counts_remain_unknown(self):
        data = self.hub({"results": []})
        self.assertIsNone(data["answered"])
        self.assertEqual("unknown", data["status"])

    def test_hub_request_timeout_and_auth(self):
        for exc, expected in [(TimeoutError(), "timeout"),
                              (urllib.error.HTTPError("", 401, "", {}, io.BytesIO()), "auth")]:
            data = self.hub(exc)
            self.assertFalse(data["complete"])
            self.assertEqual(expected, data["failures"][0]["error_type"])

    def test_rejection_prevents_fallback(self):
        self.identity.return_value = dict(ok=False, _status=401)
        code, result = self.cli("search", "示例", "--json")
        self.assertNotEqual(0, code)
        self.assertEqual("whoami", json.loads(result)["failures"][0]["stage"])
        self.get.assert_not_called()
        self.identity.assert_called_once()

    def test_rejected_legacy_list_never_probes_cached_nodes(self):
        self.identity.return_value = {"ok": False, "_status": 404}
        self.get.side_effect = urllib.error.HTTPError("", 403, "", {}, io.BytesIO())
        with patch.object(q, "_probe_online") as probe:
            _, raw = self.cli("search", "示例", "--json")
            data = json.loads(raw)
            self.assertEqual(data["failures"][0]["http_status"], 403)
            self.assertEqual(data["failures"][0]["stage"], "libraries")
            self.assertFalse(data["complete"])
            probe.assert_not_called()

    def test_identity_is_independent_of_local_alias(self):
        with patch.object(q, "_skill_version_note", return_value="test"):
            _, text = self.cli("whoami")
        self.assertIn("中心认定身份：Demo", text)
        self.assertNotIn("未登记", text)

    def test_desktop_summary(self):
        self.desktop.return_value = True
        payload = dict(librariesQueried=2, librariesAnswered=1, results=[],
                       unreachableLibraries=["node"], timedOutTargets=[{"libKey": "lib-test"}])
        with patch.object(q, "_local_federated_search", return_value=payload):
            _, output = self.cli("search", "示例", "--json")
        data = json.loads(output)
        self.assertEqual(1, data["answered"])
        self.assertEqual("timeout", data["failures"][0]["error_type"])
        self.assertFalse(data["complete"])

    def test_probe_does_not_call_refused_or_slow_service_offline(self):
        for error, expected in [(urllib.error.HTTPError("", 401, "", {}, io.BytesIO()), "auth"),
                                (TimeoutError(), "timeout")]:
            self.get.side_effect = error
            libs = q._probe_online([dict(name="Demo", url="http://localhost:1234/", online=True)])
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                q.print_libraries(libs, "cache+health")
            self.assertEqual(expected, libs[0]["health"])
            self.assertNotIn("离线", out.getvalue())

    def test_legacy_401_does_not_reduce_next_timeout(self):
        url = "http://localhost:1234/"
        self.get.side_effect = [urllib.error.HTTPError(url, 401, "", {}, io.BytesIO()), {"results": []}]
        for _ in range(2):
            q.search_all([dict(url=url, name="Demo")], "示例", name="")
        self.assertEqual([3.0, 3.0], [c.kwargs["timeout"] for c in self.get.call_args_list])

    def test_slow_success_stays_generous(self):
        book = q.LatencyBook()
        book.record("a", 1900, True)
        book.record("a", 3000, False, "timeout")
        self.assertEqual(6, book.timeout_for("a"))
        book.record("b", 0, False, "connection")
        self.assertEqual(3, book.timeout_for("b"))
        book.record("b", 0, False, "connection")
        self.assertEqual(2, book.timeout_for("b"))
        book.entries["b"]["last_fail"] -= 121
        self.assertEqual(3, book.timeout_for("b"))
