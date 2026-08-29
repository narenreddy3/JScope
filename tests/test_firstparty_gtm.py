import unittest

from jscope.secrets import extract_from_code as S
from jscope.endpoints import (filter_first_party, is_third_party,
                              is_valid_endpoint, filter_valid)


class TestGtmFalsePositive(unittest.TestCase):
    def test_vtp_value_not_flagged(self):
        # GTM macro reference assigned to a *key*-named var — was a false positive
        code = 'var apiKeys = "vtp_uniqueTriggerIdSomethingKeys";'
        types = {f["type"] for f in S(code, "gtm.js")}
        self.assertNotIn("generic-secret", types)

    def test_vtp_name_not_flagged(self):
        code = 'var vtp_secretKey = "aSjd8f7a9sdf7a9sdfKeys";'
        self.assertNotIn("generic-secret", {f["type"] for f in S(code, "gtm.js")})

    def test_real_secret_still_flagged(self):
        code = 'var apiSecret = "a9Xk2Lm8Qp7Zw3Rt6Yv1Bn4Cd5Ef0Gh";'
        self.assertIn("generic-secret", {f["type"] for f in S(code, "app.js")})


class TestFirstPartyFilter(unittest.TestCase):
    def test_third_party_host_dropped(self):
        eps = [
            {"url": "https://www.google-analytics.com/collect", "module": "a.js"},
            {"url": "https://api.myapp.com/v1/users", "module": "a.js"},
        ]
        kept = filter_first_party(eps)
        self.assertEqual([e["url"] for e in kept],
                         ["https://api.myapp.com/v1/users"])

    def test_third_party_module_dropped(self):
        eps = [
            {"url": "/g/collect", "module": "gtm.js"},
            {"url": "/api/orders", "module": "app.bundle.js"},
        ]
        kept = filter_first_party(eps)
        self.assertEqual([e["url"] for e in kept], ["/api/orders"])

    def test_relative_beacon_path_dropped(self):
        self.assertTrue(is_third_party({"url": "/ccm/collect", "module": "x"}))
        self.assertTrue(is_third_party({"url": "/pagead/conversion", "module": "x"}))
        self.assertFalse(is_third_party({"url": "/api/editor/view", "module": "x"}))

    def test_first_party_relative_kept(self):
        eps = [{"url": "/api/editor/view", "module": "app.js"},
               {"url": "/_/service_worker", "module": "app.js"}]
        self.assertEqual(len(filter_first_party(eps)), 2)


class TestValidityFilter(unittest.TestCase):
    def _s(self, url):
        return {"url": url, "kind": "string"}

    def test_malformed_dropped(self):
        for bad in ("//", "http://.", '/wp-content"],', "https://www.%/x",
                    "http://", "https://.", "/", 'a"b', "/path with space"):
            self.assertFalse(is_valid_endpoint(self._s(bad)), bad)

    def test_valid_kept(self):
        for good in ("/api/editor/view", "https://editor-api.webflow.com/api/editor/view",
                     "https://d3e54v103j8qbb.cloudfront.net/img/x.svg",
                     "wss://rt.acme.dev/stream", "/internal/metrics"):
            self.assertTrue(is_valid_endpoint(self._s(good)), good)

    def test_resolved_calls_always_valid(self):
        # graphql/websocket shapes aren't URLs — must never be dropped
        self.assertTrue(is_valid_endpoint({"url": "query Orders", "kind": "graphql"}))
        self.assertTrue(is_valid_endpoint({"url": "wss://x/y", "kind": "websocket"}))

    def test_template_url_kept(self):
        self.assertTrue(is_valid_endpoint(
            {"url": "https://api.acme.dev/v3/users/${id}", "kind": "fetch"}))
        self.assertTrue(is_valid_endpoint(
            self._s("https://api.acme.dev/search?q=${q}")))

    def test_filter_valid(self):
        eps = [self._s("/good"), self._s("//"), self._s('bad"]')]
        self.assertEqual([e["url"] for e in filter_valid(eps)], ["/good"])


if __name__ == "__main__":
    unittest.main()
