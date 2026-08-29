import unittest

from jscope.libraries import extract_from_code as E, _lt, _in_range


def libs(findings):
    return {(f["library"], f["version"]) for f in findings}


def cves(findings):
    out = set()
    for f in findings:
        out.update(f["cves"])
    return out


class TestVersionCompare(unittest.TestCase):
    def test_lt(self):
        self.assertTrue(_lt("3.3.1", "3.4.0"))
        self.assertFalse(_lt("3.6.0", "3.5.0"))
        self.assertTrue(_lt("4.17.11", "4.17.21"))
        self.assertFalse(_lt("2.0.0", "2.0.0"))

    def test_in_range(self):
        v = {"atOrAbove": "4.0.0", "below": "4.3.1"}
        self.assertTrue(_in_range("4.2.1", v))
        self.assertFalse(_in_range("3.4.0", v))   # below atOrAbove
        self.assertFalse(_in_range("4.3.1", v))   # at fix version


class TestDetection(unittest.TestCase):
    def test_jquery_vulnerable(self):
        f = E('/*! jQuery v3.3.1 */ a.fn.jquery="3.3.1";', "jquery.min.js")
        self.assertIn(("jquery", "3.3.1"), libs(f))
        self.assertIn("CVE-2019-11358", cves(f))
        self.assertIn("CVE-2020-11022", cves(f))

    def test_jquery_patched_not_vulnerable(self):
        f = E('/*! jQuery v3.6.0 */ a.fn.jquery="3.6.0";', "jquery.js")
        self.assertTrue(all(not x["vulnerable"] for x in f))
        self.assertEqual(cves(f), set())

    def test_lodash_all_cves(self):
        f = E('/** @license lodash 4.17.11 */ function lodash(){}', "x.js")
        self.assertEqual(cves(f),
                         {"CVE-2019-10744", "CVE-2020-8203", "CVE-2021-23337"})

    def test_moment_banner(self):
        f = E("//! moment.js\n//! version : 2.24.0\nfunction moment(){}", "moment.js")
        self.assertIn(("moment", "2.24.0"), libs(f))
        self.assertIn("CVE-2022-31129", cves(f))

    def test_bootstrap_range(self):
        f = E("/*! Bootstrap v4.1.0 */ var bootstrap;", "bootstrap.js")
        self.assertIn("CVE-2019-8331", cves(f))

    def test_no_false_positive_on_plain_code(self):
        f = E('const x = fetch("/api"); const VERSION = "1.0.0";', "app.js")
        self.assertEqual(f, [])

    def test_severity_present(self):
        f = E('/*! jQuery v1.7.0 */ a.fn.jquery="1.7.0";', "jquery.js")
        self.assertTrue(all("severity" in x for x in f))

    def test_lodash_version_near_name_still_detected(self):
        # generic VERSION= within window of "lodash" -> trusted
        code = 'function lodash(){} var VERSION = "4.17.10"; lodash.VERSION=VERSION;'
        self.assertIn(("lodash", "4.17.10"), libs(E(code, "x.js")))

    def test_no_misattribution_across_bundle(self):
        # "lodash" appears, but a DIFFERENT library's VERSION is far away ->
        # must NOT be attributed to lodash (proximity guard).
        code = ('/* references lodash somewhere in a comment */\n'
                + ("x=1;\n" * 300)
                + 'var VERSION = "9.9.9";')  # 9.9.9 is >1500 chars from "lodash"
        got = {v for (l, v) in libs(E(code, "app.js")) if l == "lodash"}
        self.assertNotIn("9.9.9", got)


if __name__ == "__main__":
    unittest.main()
