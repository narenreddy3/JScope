"""Cross-module taint linking (§8.3 project driver)."""
import unittest

from jscope.core.model import JScopeModule, ReconstructedProject
from jscope.core.graph import build_graph
from jscope import taint


def project(modules):
    mods = [JScopeModule(id=i, name=i, path=i, code=c) for i, c in modules]
    return ReconstructedProject(source="t", bundler="esbuild", modules=mods,
                                graph=build_graph(mods))


class TestCrossModule(unittest.TestCase):
    def test_tainted_export_flows_to_importer(self):
        producer = ("producer.js",
                    "export const evil = location.hash;")
        consumer = ("consumer.js",
                    "import { evil } from './producer.js';\n"
                    "el.innerHTML = evil;")
        proj = project([producer, consumer])
        findings = taint.extract_taint(proj)
        sinks = {(f["module"], f["vuln"]) for f in findings}
        self.assertIn(("consumer.js", "dom-xss"), sinks)

    def test_untainted_export_no_finding(self):
        producer = ("producer.js", "export const safe = 'constant';")
        consumer = ("consumer.js",
                    "import { safe } from './producer.js';\n"
                    "el.innerHTML = safe;")
        proj = project([producer, consumer])
        findings = taint.extract_taint(proj)
        self.assertEqual(len(findings), 0)


if __name__ == "__main__":
    unittest.main()
