"""Acceptance targets from §10 — exact numbers from the reference build."""
import unittest

from jscope.core.pipeline import analyze, AnalyzeOptions
from jscope import endpoints, routes, secrets, taint
from tests.helpers import load


def _analyze(name):
    return analyze(load(name), AnalyzeOptions(name=name))


class TestEndpoints(unittest.TestCase):
    def setUp(self):
        self.eps = endpoints.extract_endpoints(_analyze("api-client.js"))

    def test_count_nine(self):
        self.assertEqual(len(self.eps), 9)

    def test_specific_endpoints(self):
        pairs = {(e["method"], e["url"], e["kind"]) for e in self.eps}
        self.assertIn(("GET",
            "https://api.acme.dev/v3/orders?status=${status}&limit=${limit}&page=${page}",
            "axios"), pairs)
        self.assertIn(("POST", "https://api.acme.dev/v3/users", "fetch"), pairs)
        self.assertIn(("DELETE", "https://api.acme.dev/v3/sessions/${id}", "xhr"), pairs)
        self.assertIn(("GET", "wss://rt.acme.dev/stream", "websocket"), pairs)
        self.assertIn(("POST", "/legacy/auth/login", "jquery"), pairs)

    def test_graphql_op(self):
        gql = [e for e in self.eps if e["kind"] == "graphql"]
        self.assertEqual(len(gql), 1)
        self.assertEqual(gql[0]["url"], "query Orders")

    def test_axios_params(self):
        orders = [e for e in self.eps if "orders" in e["url"]][0]
        self.assertEqual(set(orders["params"]), {"status", "limit", "page"})

    def test_three_string_endpoints(self):
        strings = [e for e in self.eps if e["kind"] == "string"]
        self.assertEqual(len(strings), 3)


class TestRoutes(unittest.TestCase):
    def setUp(self):
        self.routes = routes.extract_routes(_analyze("spa-routes.js"))

    def test_count_seven(self):
        self.assertEqual(len(self.routes), 7)

    def test_nested_path(self):
        paths = {r["path"] for r in self.routes}
        self.assertIn("/admin/users/:id/edit", paths)
        self.assertIn("/admin/billing/export", paths)

    def test_redirect(self):
        red = [r for r in self.routes if "redirect" in r["flags"]]
        self.assertEqual(len(red), 1)
        self.assertEqual(red[0]["path"], "/old-dashboard")
        self.assertIn("/admin", red[0]["detail"])

    def test_dynamic_flag(self):
        edit = [r for r in self.routes if r["path"] == "/admin/users/:id/edit"][0]
        self.assertIn("dynamic", edit["flags"])


class TestSecrets(unittest.TestCase):
    def setUp(self):
        self.secrets = secrets.extract_secrets(_analyze("config.leak.js"))

    def test_count_seven_five_sensitive(self):
        self.assertEqual(len(self.secrets), 7)
        sensitive = [s for s in self.secrets if s["classification"] == "sensitive"]
        self.assertEqual(len(sensitive), 5)

    def test_types(self):
        types = {s["type"] for s in self.secrets}
        for expected in ("github-token", "stripe-secret-key", "aws-access-key-id",
                         "basic-auth-url", "jwt", "google-api-key",
                         "stripe-publishable-key"):
            self.assertIn(expected, types, expected)

    def test_public_classification(self):
        by_type = {s["type"]: s for s in self.secrets}
        self.assertEqual(by_type["google-api-key"]["classification"], "public")
        self.assertEqual(by_type["stripe-publishable-key"]["classification"], "public")

    def test_jwt_expired(self):
        jwt = [s for s in self.secrets if s["type"] == "jwt"][0]
        self.assertIn("2020-09-13", jwt["reason"])
        self.assertIn("expired", jwt["reason"])

    def test_placeholder_not_flagged(self):
        previews = [s["preview"] for s in self.secrets]
        self.assertFalse(any("YOUR_API_KEY" in p for p in previews))

    def test_lone_aws_id_stays_high(self):
        # config.leak.js has an AKIA id but no secret -> must NOT escalate.
        aws = [s for s in self.secrets if s["type"] == "aws-access-key-id"][0]
        self.assertEqual(aws["severity"], "high")


class TestTaint(unittest.TestCase):
    def setUp(self):
        self.taint = taint.extract_taint(_analyze("dom-sinks.js"))

    def test_count_six(self):
        self.assertEqual(len(self.taint), 6)

    def test_vulns(self):
        keys = {(t["vuln"], t["sink"]) for t in self.taint}
        self.assertIn(("code-injection", "eval"), keys)
        self.assertIn(("dom-xss", ".innerHTML"), keys)
        self.assertIn(("dom-xss", "document.write"), keys)
        self.assertIn(("open-redirect", "location.href"), keys)
        self.assertIn(("postmessage", "missing event.origin check"), keys)

    def test_sources_resolved(self):
        # sources should be the real origin, not "tainted variable"
        eval_finding = [t for t in self.taint if t["sink"] == "eval"][0]
        self.assertEqual(eval_finding["source"], "location.hash")

    def test_severity_map(self):
        by_sink = {t["sink"]: t for t in self.taint}
        self.assertEqual(by_sink["eval"]["severity"], "critical")
        self.assertEqual(by_sink[".innerHTML"]["severity"], "high")


class TestWebpack(unittest.TestCase):
    def test_two_modules_edge(self):
        proj = _analyze("app.bundle.js")
        self.assertEqual(proj.bundler, "webpack")
        ids = {m.id for m in proj.modules}
        self.assertEqual(ids, {"423", "556"})
        edges = {(e["from"], e["to"]) for e in proj.graph["edges"]}
        self.assertIn(("423", "556"), edges)


if __name__ == "__main__":
    unittest.main()
