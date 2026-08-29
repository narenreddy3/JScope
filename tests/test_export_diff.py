import unittest

from jscope import diff, export


EPS = [
    {"method": "GET", "url": "https://api.x.dev/v3/users/${id}", "kind": "fetch",
     "params": ["id"], "confidence": "high"},
    {"method": "POST", "url": "/legacy/login", "kind": "jquery", "params": [],
     "confidence": "high"},
    {"method": "GET", "url": "wss://rt.x.dev/s", "kind": "websocket", "params": [],
     "confidence": "high"},
    {"method": "POST", "url": "query Foo", "kind": "graphql", "params": [],
     "confidence": "high"},
]


class TestExport(unittest.TestCase):
    def test_openapi_templatizes(self):
        oa = export.to_openapi(EPS)
        self.assertIn("/v3/users/{id}", oa["paths"])

    def test_openapi_excludes_ws_graphql(self):
        oa = export.to_openapi(EPS)
        for p in oa["paths"]:
            self.assertNotIn("wss", p)
            self.assertNotIn("query", p)

    def test_wordlists_clean(self):
        wl = export.to_wordlists(EPS)
        self.assertNotIn("wss://", wl["urls.txt"])
        self.assertNotIn("query Foo", wl["urls.txt"])
        self.assertIn("id", wl["params.txt"])

    def test_postman_shape(self):
        pm = export.to_postman(EPS)
        self.assertIn("item", pm)
        self.assertTrue(all("request" in it for it in pm["item"]))


TAINT = [
    {"vuln": "dom-xss", "sink": ".innerHTML", "source": "location.hash",
     "severity": "high", "confidence": "high", "module": "app.js", "line": 12,
     "column": 3},
    {"vuln": "code-injection", "sink": "eval", "source": "location.hash",
     "severity": "critical", "confidence": "high", "module": "app.js", "line": 4},
]
SECRETS = [
    {"type": "github-token", "severity": "critical", "classification": "sensitive",
     "reason": "GitHub token", "preview": "ghp_…AB", "module": "cfg.js", "line": 6},
    {"type": "stripe-publishable-key", "severity": "low", "classification": "public",
     "reason": "publishable", "preview": "pk_…", "module": "cfg.js", "line": 9},
]


class TestSarif(unittest.TestCase):
    def setUp(self):
        self.doc = export.to_sarif(TAINT, SECRETS)

    def test_shape(self):
        self.assertEqual(self.doc["version"], "2.1.0")
        self.assertEqual(len(self.doc["runs"]), 1)
        self.assertEqual(self.doc["runs"][0]["tool"]["driver"]["name"], "JScope")

    def test_public_secret_excluded(self):
        rule_ids = {r["ruleId"] for r in self.doc["runs"][0]["results"]}
        self.assertIn("jscope/secret/github-token", rule_ids)
        self.assertNotIn("jscope/secret/stripe-publishable-key", rule_ids)

    def test_severity_maps_to_level(self):
        by_rule = {r["ruleId"]: r for r in self.doc["runs"][0]["results"]}
        self.assertEqual(by_rule["jscope/taint/code-injection"]["level"], "error")

    def test_location_has_line(self):
        res = self.doc["runs"][0]["results"][0]
        region = res["locations"][0]["physicalLocation"]["region"]
        self.assertIn("startLine", region)


class TestDiff(unittest.TestCase):
    def test_snapshot_stable_keys(self):
        results = {"endpoints": EPS, "secrets": [], "taint": [], "routes": [],
                   "modules": [{"id": "a", "size": 10}]}
        snap = diff.snapshot(results)
        self.assertIn("endpoints", snap["categories"])
        # no line numbers in keys
        self.assertTrue(all(":" not in k or "//" in k or "query" in k or "wss" in k
                            for k in snap["categories"]["endpoints"]))

    def test_diff_added_removed(self):
        old = diff.snapshot({"endpoints": EPS[:2]})
        new = diff.snapshot({"endpoints": EPS})
        d = diff.diff(old, new)
        self.assertTrue(diff.has_changes(d))
        self.assertEqual(diff.count_new(d), 2)

    def test_no_changes(self):
        snap = diff.snapshot({"endpoints": EPS})
        d = diff.diff(snap, snap)
        self.assertFalse(diff.has_changes(d))


if __name__ == "__main__":
    unittest.main()
