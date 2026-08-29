"""Headless crawl: URL logic + BFS crawl loop against a simulated CDP."""
import json
import unittest

from jscope import crawl
from jscope.crawl import (normalize_url, same_origin, origin_of, should_visit,
                          crawl_with_cdp, scripts_to_inputs)


class TestUrlLogic(unittest.TestCase):
    def test_same_origin(self):
        o = origin_of("https://site.test/")
        self.assertTrue(same_origin("https://site.test/about", o))
        self.assertFalse(same_origin("https://evil.test/x", o))
        self.assertFalse(same_origin("http://site.test/x", o))  # scheme differs

    def test_normalize_drops_fragment(self):
        self.assertEqual(normalize_url("https://s.test/a?b=1#frag"),
                         "https://s.test/a?b=1")
        self.assertEqual(normalize_url("mailto:x@y.com"), "")
        self.assertEqual(normalize_url("javascript:void(0)"), "")

    def test_should_visit(self):
        o = origin_of("https://site.test/")
        visited = {"https://site.test/seen"}
        self.assertTrue(should_visit("https://site.test/new", o, visited))
        self.assertFalse(should_visit("https://site.test/seen", o, visited))
        self.assertFalse(should_visit("https://evil.test/", o, visited))


class FakeCDP:
    """Simulates a CDP session over a small same-origin site."""

    def __init__(self, site):
        self.site = site          # {url: {"scripts": {sid: src}, "links": [...]}}
        self._q = []              # pending messages for poll()
        self._id = 0
        self._current = None

    def _next(self):
        self._id += 1
        return self._id

    def call(self, method, params=None):
        cid = self._next()
        if method == "Runtime.evaluate":
            links = self.site.get(self._current, {}).get("links", [])
            return {"id": cid, "result": {"result":
                    {"type": "string", "value": json.dumps(links)}}}
        return {"id": cid, "result": {}}

    def send(self, method, params=None):
        cid = self._next()
        if method == "Page.navigate":
            self._current = params["url"]
            for sid, src in self.site.get(self._current, {}).get("scripts", {}).items():
                self._q.append({"method": "Debugger.scriptParsed",
                                "params": {"scriptId": sid,
                                           "url": f"{self._current}#{sid}.js"}})
        elif method == "Debugger.getScriptSource":
            sid = params["scriptId"]
            src = None
            for page in self.site.values():
                if sid in page.get("scripts", {}):
                    src = page["scripts"][sid]
            self._q.append({"id": cid, "result": {"scriptSource": src or ""}})
        return cid

    def poll(self, timeout=0.1):
        return self._q.pop(0) if self._q else None


SITE = {
    "https://site.test/": {
        "scripts": {"s1": "home();"},
        "links": ["https://site.test/about", "https://evil.test/x",
                  "https://site.test/"],
    },
    "https://site.test/about": {
        "scripts": {"s2": "about();"},
        "links": ["https://site.test/", "https://site.test/contact"],
    },
    "https://site.test/contact": {
        "scripts": {"s3": "contact();"},
        "links": [],
    },
}


class TestCrawlLoop(unittest.TestCase):
    def _run(self, **kw):
        cdp = FakeCDP(SITE)
        return crawl_with_cdp(cdp, "https://site.test/", settle=0.5,
                              idle_gap=0.12, **kw)

    def test_visits_same_origin_only(self):
        res = self._run(max_pages=20, max_depth=2)
        self.assertEqual(set(res["visited"]),
                         {"https://site.test/", "https://site.test/about",
                          "https://site.test/contact"})

    def test_collects_all_scripts(self):
        res = self._run(max_pages=20, max_depth=2)
        srcs = "\n".join(s["source"] for s in res["scripts"].values())
        self.assertIn("home();", srcs)
        self.assertIn("about();", srcs)
        self.assertIn("contact();", srcs)
        self.assertEqual(len(scripts_to_inputs(res["scripts"])), 3)

    def test_excludes_cross_origin(self):
        res = self._run(max_pages=20, max_depth=2)
        self.assertNotIn("https://evil.test/x", res["visited"])

    def test_max_pages_cap(self):
        res = self._run(max_pages=1, max_depth=2)
        self.assertEqual(len(res["visited"]), 1)

    def test_max_depth_cap(self):
        # depth 1 from "/" reaches /about but not /contact (which is depth 2)
        res = self._run(max_pages=20, max_depth=1)
        self.assertIn("https://site.test/about", res["visited"])
        self.assertNotIn("https://site.test/contact", res["visited"])


if __name__ == "__main__":
    unittest.main()
