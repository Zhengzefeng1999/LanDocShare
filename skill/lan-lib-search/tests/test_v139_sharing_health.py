"""v1.3.9：验证 Skill 端对本机回环与中心代理单向共享异常（403 sharing_health_blocked / 200 crossLibraryPaused）的解析与提示。"""

import io
import json
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import query  # noqa: E402


class TestV139SharingHealthSkill(unittest.TestCase):
    def test_extract_sharing_health_block_403(self):
        body = json.dumps({
            "ok": False,
            "sharing_health_blocked": True,
            "error": "单向通信异常测试消息",
            "sharing_health": {"status": "blocked", "crossLibraryPaused": True},
        }, ensure_ascii=False).encode("utf-8")
        err = urllib.error.HTTPError(
            "http://127.0.0.1:8767/api/v2/hub/skill/search",
            403,
            "Forbidden",
            hdrs={},
            fp=io.BytesIO(body),
        )
        parsed = query._extract_sharing_health_block(err)
        self.assertIsNotNone(parsed)
        self.assertTrue(parsed["blocked"])
        self.assertIn("单向通信异常", parsed["error"])

    def test_hub_skill_search_blocked_prints_guidance_and_records_meta(self):
        body = json.dumps({
            "ok": False,
            "sharing_health_blocked": True,
            "error": "您的电脑可以连接院内登记中心，但其他同事持续无法访问您已共享的资料库",
            "sharing_health": {"status": "blocked", "crossLibraryPaused": True},
        }, ensure_ascii=False).encode("utf-8")
        err = urllib.error.HTTPError(
            "http://127.0.0.1:8767/api/v2/hub/skill/search?q=test",
            403,
            "Forbidden",
            hdrs={},
            fp=io.BytesIO(body),
        )
        meta = {"failures": []}
        buf = io.StringIO()
        with mock.patch.object(query, "hub_skill_url", return_value="http://127.0.0.1:8767/api/v2/hub/skill/search?q=test"), \
             mock.patch.object(query, "_get_json", side_effect=err), \
             mock.patch.object(sys, "stderr", buf):
            rows = query.hub_skill_search("test", meta=meta)
        self.assertEqual(rows, [])
        self.assertTrue(meta.get("sharing_health_blocked"))
        self.assertIn("单向共享异常", buf.getvalue())
        self.assertIn("暂时关闭共享", buf.getvalue())

    def test_local_federated_search_blocked_surfaces_error(self):
        body = json.dumps({
            "ok": False,
            "sharing_health_blocked": True,
            "error": "跨库检索已暂停",
            "sharingHealth": {"status": "blocked", "crossLibraryPaused": True},
        }, ensure_ascii=False).encode("utf-8")
        err = urllib.error.HTTPError(
            "http://127.0.0.1:8766/api/v2/federated/search?q=test&scope=others",
            403,
            "Forbidden",
            hdrs={},
            fp=io.BytesIO(body),
        )
        with mock.patch.object(query, "_local_get_json", side_effect=err):
            res = query._local_federated_search("test", scope="others")
        self.assertTrue(res.get("sharing_health_blocked"))
        self.assertEqual(res["failure"]["error_type"], "sharing_health_blocked")


if __name__ == "__main__":
    unittest.main()
