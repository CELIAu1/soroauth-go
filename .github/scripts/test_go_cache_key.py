import tempfile
import unittest
from pathlib import Path

import go_cache_key


class GoCacheKeyTest(unittest.TestCase):
    def test_toolchain_change_misses(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            go_mod = root / "go.mod"
            go_sum = root / "go.sum"
            go_mod.write_text("module example\n\ngo 1.26\ntoolchain go1.26.3\n", encoding="utf-8")
            go_sum.write_text("example v1.0 h1:abc\n", encoding="utf-8")
            first = go_cache_key.cache_key("Linux", go_mod, [go_mod, go_sum])
            go_mod.write_text("module example\n\ngo 1.26\ntoolchain go1.27.1\n", encoding="utf-8")
            second = go_cache_key.cache_key("Linux", go_mod, [go_mod, go_sum])
        self.assertNotEqual(first, second)

    def test_module_graph_change_misses(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            go_mod = root / "go.mod"
            go_sum = root / "go.sum"
            go_mod.write_text("module example\n\ngo 1.26\ntoolchain go1.26.3\n", encoding="utf-8")
            go_sum.write_text("example v1.0 h1:abc\n", encoding="utf-8")
            first = go_cache_key.cache_key("Linux", go_mod, [go_mod, go_sum])
            go_sum.write_text("example v1.1 h1:def\n", encoding="utf-8")
            second = go_cache_key.cache_key("Linux", go_mod, [go_mod, go_sum])
        self.assertNotEqual(first, second)

    def test_same_toolchain_and_graph_is_stable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            go_mod = root / "go.mod"
            go_sum = root / "go.sum"
            go_mod.write_text("module example\n\ngo 1.26\ntoolchain go1.26.3\n", encoding="utf-8")
            go_sum.write_text("example v1.0 h1:abc\n", encoding="utf-8")
            first = go_cache_key.cache_key("Linux", go_mod, [go_mod, go_sum])
            second = go_cache_key.cache_key("Linux", go_mod, [go_mod, go_sum])
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
