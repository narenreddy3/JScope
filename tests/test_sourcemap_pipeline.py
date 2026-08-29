import base64
import json
import unittest

from jscope.core.pipeline import analyze, AnalyzeOptions
from jscope.core.sourcemap import clean_source_path, modules_from_map


class TestSourceMap(unittest.TestCase):
    def test_clean_path(self):
        self.assertEqual(clean_source_path("webpack://app/./src/a.js"), "src/a.js")
        self.assertEqual(clean_source_path("../../x.js"), "x.js")
        self.assertEqual(clean_source_path(""), "unknown.js")

    def test_modules_from_map(self):
        sm = {"version": 3, "sources": ["src/a.js", "src/b.js"],
              "sourcesContent": ["const a=1;", "const b=2;"]}
        mods, warnings = modules_from_map(sm)
        self.assertEqual(len(mods), 2)
        self.assertEqual(warnings, [])

    def test_map_without_content_warns(self):
        sm = {"version": 3, "sources": ["a.js"]}
        mods, warnings = modules_from_map(sm)
        self.assertEqual(mods, [])
        self.assertTrue(warnings)

    def test_inline_map_reconstruction(self):
        sm = {"version": 3, "sources": ["src/orig.js"],
              "sourcesContent": ["const secret = 'sk_live_abc';"]}
        b64 = base64.b64encode(json.dumps(sm).encode()).decode()
        code = ("console.log(1);\n"
                f"//# sourceMappingURL=data:application/json;base64,{b64}\n")
        proj = analyze(code, AnalyzeOptions(name="bundle.js"))
        self.assertTrue(proj.used_source_map)
        self.assertEqual(proj.modules[0].path, "src/orig.js")
        self.assertTrue(proj.modules[0].from_source_map)


class TestPipeline(unittest.TestCase):
    def test_fallback_single_module(self):
        proj = analyze("const x = 1;", AnalyzeOptions(name="t.js"))
        self.assertEqual(len(proj.modules), 1)

    def test_deob_joins_split_url(self):
        proj = analyze('const u = "https://a.dev/" + "v1";',
                       AnalyzeOptions(name="t.js"))
        self.assertIn("https://a.dev/v1", proj.modules[0].code)

    def test_no_deobfuscate_option(self):
        proj = analyze('var u = "a" + "b";',
                       AnalyzeOptions(name="t.js", deobfuscate=False))
        self.assertIn('"a" + "b"', proj.modules[0].code)


if __name__ == "__main__":
    unittest.main()
