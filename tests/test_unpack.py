"""Segmentation unit targets (§10), including inert must-NOT-split cases."""
import unittest

from jscope.core.unpack import esbuild, rollup, webpack


class TestEsbuild(unittest.TestCase):
    def test_banner_segmentation(self):
        code = (
            "// src/index.js\n"
            "var a = 1;\n"
            "require_utils();\n"
            "// src/utils.js\n"
            "function util(){ return 2; }\n"
        )
        mods = esbuild.unpack(code)
        self.assertIsNotNone(mods)
        ids = {m.id for m in mods}
        self.assertEqual(ids, {"src/index.js", "src/utils.js"})

    def test_repeated_banner_merges(self):
        code = (
            "// src/a.js\n"
            "var x = 1;\n"
            "// src/b.js\n"
            "var y = 2;\n"
            "// src/a.js\n"
            "var z = 3;\n"
        )
        mods = esbuild.unpack(code)
        self.assertIsNotNone(mods)
        ids = [m.id for m in mods]
        self.assertEqual(sorted(set(ids)), ["src/a.js", "src/b.js"])
        a = [m for m in mods if m.id == "src/a.js"][0]
        self.assertIn("var x", a.code)
        self.assertIn("var z", a.code)  # merged

    def test_structural_wrappers(self):
        code = (
            'var mod_a = __commonJS({ "a.js"(exports, module){ exports.x = 1; } });\n'
            'var mod_b = __commonJS({ "b.js"(exports, module){ exports.y = 2; } });\n'
        )
        mods = esbuild.unpack(code)
        self.assertIsNotNone(mods)
        self.assertEqual({m.id for m in mods}, {"a.js", "b.js"})


class TestRollup(unittest.TestCase):
    def test_cjs_wrappers(self):
        code = (
            "function requireDep(){ if (hasRequiredDep) return dep; "
            "hasRequiredDep = 1; dep = { greet: 1 }; return dep; }\n"
            "function requireOther(){ if (hasRequiredOther) return other; "
            "hasRequiredOther = 1; other = { bye: 2 }; return other; }\n"
        )
        mods = rollup.unpack(code)
        self.assertIsNotNone(mods)
        self.assertIn("dep", {m.id for m in mods})

    def test_plain_scope_hoisted_not_split(self):
        # correct-or-inert: no boundaries -> return None (single-module fallback)
        code = "const a = 1; function b(){ return a; } const c = b();"
        self.assertIsNone(rollup.unpack(code))


class TestWebpack(unittest.TestCase):
    def test_small_helper_table_not_registry(self):
        # A large file with a small function-object must NOT be split.
        big = "const noise = '" + ("x" * 5000) + "';\n"
        helper = "const h = { a: () => 1, b: () => 2 };\n"
        code = big + helper + "console.log(h.a());"
        mods = webpack.unpack(code)
        # either None (fallback) or does not treat the tiny table as registry
        self.assertTrue(mods is None or len(mods) < 2)


if __name__ == "__main__":
    unittest.main()
