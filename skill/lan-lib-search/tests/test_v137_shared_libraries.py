"""v1.3.7 分库明细（shared_libraries）的 Skill 单测。

背景：以前中心每台机器只发一条公告（lib_name 只带第一个共享库），Skill 的
`_expand_named_libraries()` 只能拿 `lib_names` 按分号猜出几个库名——库名有了，
但每座库各有多少篇、库 id 是什么全都不知道，`--lib <第二个库名>` 在中心那一跳
还可能被过滤掉。v1.3.7 起中心随名单下发 `shared_libraries = [{id, name, doc_count}]`。

覆盖：
  · 有条目带非空 `shared_libraries` 时，按其中每条展开，副本填上真实库名、
    分库篇数与 lib_id；
  · 没有 `shared_libraries`（老中心 / 老节点）时，完全走原来的 `lib_names` 逻辑，
    行为与 v1.3.6 逐字一致（100% 兼容）；
  · `print_libraries()`：单库条目保持原来的 1 行格式不变（不破坏既有单测断言），
    多库条目头部总数按真实库数统计，主行给「共 N 个共享库 · 总篇数」，
    随后逐库缩进输出 `└ <库名> · <分库篇数> 篇`；
  · 脏数据（名字空白、篇数非数字/负数、字段类型不对）不抛异常。

跑法：
    PYTHONUTF8=1 python -m unittest discover -s skill/lan-lib-search/tests -v

不联网、不碰本机正在运行的桌面端（纯函数级测试）。
"""

from __future__ import annotations

import contextlib
import importlib.util
import io as _io
import sys
import unittest
from pathlib import Path

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "query.py"
_spec = importlib.util.spec_from_file_location("lanlib_query_v137", _SCRIPT)
q = importlib.util.module_from_spec(_spec)
sys.modules["lanlib_query_v137"] = q
_spec.loader.exec_module(q)  # type: ignore[union-attr]


def _two_lib_node() -> dict:
    return {
        "name": "郑泽锋",
        "lib_name": "郑泽锋的资料库",
        "lib_names": "郑泽锋的资料库;郑泽锋的资料库3",
        "doc_count": 5000,
        "online": True,
        "age_seconds": 12,
        "shared_libraries": [
            {"id": "lib-1", "name": "郑泽锋的资料库", "doc_count": 3200},
            {"id": "lib-3", "name": "郑泽锋的资料库3", "doc_count": 1800},
        ],
    }


class ExpandNamedLibrariesTests(unittest.TestCase):
    def test_expands_shared_libraries_with_real_names_and_counts(self):
        out = q._expand_named_libraries([_two_lib_node()])
        self.assertEqual(2, len(out))
        self.assertEqual("郑泽锋的资料库", out[0]["lib_name"])
        self.assertEqual(3200, out[0]["doc_count"])
        self.assertEqual("lib-1", out[0]["lib_id"])
        self.assertEqual("郑泽锋的资料库3", out[1]["lib_name"])
        self.assertEqual(1800, out[1]["doc_count"])
        self.assertEqual("lib-3", out[1]["lib_id"])
        # 两条副本都是同一库主
        self.assertEqual({"郑泽锋"}, {x["name"] for x in out})

    def test_single_entry_shared_libraries_overrides_total_doc_count(self):
        lib = {
            "name": "李四",
            "lib_name": "李四的资料库",
            "doc_count": 999,          # 旧的总篇数（可能含本机自用库）
            "online": True,
            "shared_libraries": [{"id": "l1", "name": "李四的资料库", "doc_count": 42}],
        }
        out = q._expand_named_libraries([lib])
        self.assertEqual(1, len(out))
        self.assertEqual("李四的资料库", out[0]["lib_name"])
        self.assertEqual(42, out[0]["doc_count"])

    def test_legacy_lib_names_still_works(self):
        """没有 shared_libraries 的老中心：行为与 v1.3.6 完全一致。"""
        legacy = {
            "name": "张三",
            "lib_name": "张三的资料库",
            "lib_names": "张三的资料库;水文手册",
            "doc_count": 100,
            "online": True,
        }
        out = q._expand_named_libraries([legacy])
        self.assertEqual(2, len(out))
        self.assertEqual(["张三的资料库", "水文手册"], [x["lib_name"] for x in out])
        # 老逻辑不知道分库篇数 → 保留原总篇数
        self.assertEqual([100, 100], [x["doc_count"] for x in out])
        self.assertNotIn("lib_id", out[0])

    def test_single_library_entry_untouched(self):
        single = {"name": "王五", "lib_name": "王五的资料库", "doc_count": 7, "online": True}
        out = q._expand_named_libraries([single])
        self.assertEqual(1, len(out))
        self.assertIs(single, out[0])   # 原对象，不加字段、不改篇数

    def test_single_entry_shared_libraries_matches_lib_names(self):
        lib = {
            "name": "王五",
            "lib_name": "王五的资料库",
            "lib_names": "王五的资料库",
            "doc_count": 7,
            "online": True,
            "shared_libraries": [{"id": "x", "name": "王五的资料库", "doc_count": 7}],
        }
        out = q._expand_named_libraries([lib])
        self.assertEqual(1, len(out))
        self.assertEqual("王五的资料库", out[0]["lib_name"])

    def test_garbage_entries_are_tolerated(self):
        lib = {
            "name": "脏数据",
            "lib_name": "脏数据的资料库",
            "doc_count": 10,
            "online": True,
            "shared_libraries": [
                {"name": "   "},                                   # 空名字 → 跳过
                "not-a-dict",                                      # 非对象 → 跳过
                {"id": "ok", "name": "正常库", "doc_count": "NaN"},  # 篇数非数字 → 未知
                {"id": "neg", "name": "负篇数库", "doc_count": -9},   # 负数 → 0
            ],
        }
        out = q._expand_named_libraries([lib])
        self.assertEqual(2, len(out))
        self.assertEqual("正常库", out[0]["lib_name"])
        self.assertEqual(10, out[0]["doc_count"])     # 篇数未知 → 保留原总篇数
        self.assertEqual(0, out[1]["doc_count"])

    def test_camel_case_key_also_accepted(self):
        lib = {
            "name": "驼峰",
            "lib_name": "驼峰的资料库",
            "doc_count": 5,
            "online": True,
            "sharedLibraries": [{"id": "c1", "name": "驼峰的资料库", "docCount": 5}],
        }
        out = q._expand_named_libraries([lib])
        self.assertEqual(1, len(out))
        self.assertEqual(5, out[0]["doc_count"])

    def test_empty_shared_libraries_falls_back_to_lib_names(self):
        lib = {
            "name": "空数组",
            "lib_name": "空数组的资料库",
            "lib_names": "空数组的资料库;空数组的资料库2",
            "doc_count": 30,
            "online": True,
            "shared_libraries": [],
        }
        out = q._expand_named_libraries([lib])
        self.assertEqual(2, len(out))
        self.assertEqual(["空数组的资料库", "空数组的资料库2"], [x["lib_name"] for x in out])
        self.assertEqual([30, 30], [x["doc_count"] for x in out])


class PrintLibrariesTests(unittest.TestCase):
    def _capture(self, libraries, source="hub"):
        buf = _io.StringIO()
        with contextlib.redirect_stdout(buf):
            q.print_libraries(libraries, source)
        return buf.getvalue()

    def test_single_library_line_unchanged(self):
        text = self._capture([{"name": "王五", "lib_name": "王五的资料库", "doc_count": 7,
                               "online": True, "age_seconds": 5}])
        self.assertIn("在线 1 / 1 个库（名单来源：hub）", text)
        self.assertIn("● 王五 · 王五的资料库 · 7 篇，5 秒前心跳", text)
        # 单库条目绝不出现分库缩进行
        self.assertNotIn("└", text)

    def test_multi_library_prints_breakdown_lines(self):
        text = self._capture([_two_lib_node()])
        # 头部总数按真实库数统计（2 座库，而不是 1 条公告）
        self.assertIn("在线 2 / 2 个库（名单来源：hub）", text)
        self.assertIn("● 郑泽锋 · 共 2 个共享库 · 5000 篇，12 秒前心跳", text)
        self.assertIn("└ 郑泽锋的资料库 · 3200 篇", text)
        self.assertIn("└ 郑泽锋的资料库3 · 1800 篇", text)

    def test_multi_library_unknown_counts_marked(self):
        lib = {
            "name": "老版本",
            "lib_name": "老版本的资料库",
            "doc_count": 100,
            "online": True,
            "shared_libraries": [
                {"id": "a", "name": "老版本的资料库"},
                {"id": "b", "name": "老版本的资料库2"},
            ],
        }
        text = self._capture([lib])
        self.assertIn("共 2 个共享库", text)
        self.assertIn("└ 老版本的资料库 · 篇数待升级", text)

    def test_mixed_legacy_and_new_nodes(self):
        legacy = {"name": "张三", "lib_name": "张三的资料库", "doc_count": 10, "online": True}
        text = self._capture([legacy, _two_lib_node()])
        # 1 个老式单库 + 2 座分库 = 3
        self.assertIn("在线 3 / 3 个库（名单来源：hub）", text)
        self.assertIn("● 张三 · 张三的资料库 · 10 篇", text)
        self.assertIn("└ 郑泽锋的资料库3 · 1800 篇", text)

    def test_offline_node_counts_in_total(self):
        node = dict(_two_lib_node())
        node["online"] = False
        node["age_seconds"] = 900
        text = self._capture([node])
        self.assertIn("在线 0 / 2 个库（名单来源：hub）", text)
        self.assertIn("○ 郑泽锋 · 共 2 个共享库 · 5000 篇，心跳已过期", text)


class LibSelectorTests(unittest.TestCase):
    def test_point_at_second_library_resolves_to_whole_owner(self):
        """点名第二个共享库 → 仍然查该同事的全部共享库（一人多库不能缩成第一个）。"""
        libs = q._expand_named_libraries([_two_lib_node()])
        targets = q._resolve_lib_targets(libs, "郑泽锋的资料库3")
        self.assertEqual(2, len(targets))
        self.assertEqual({"郑泽锋的资料库", "郑泽锋的资料库3"}, {t["lib_name"] for t in targets})

    def test_lib_param_uses_sub_library_name(self):
        libs = q._expand_named_libraries([_two_lib_node()])
        self.assertEqual("郑泽锋的资料库3", q._lib_param(libs[1]))


if __name__ == "__main__":
    unittest.main()
