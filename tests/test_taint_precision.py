"""Taint precision — the must-NOT-flag cases (§10)."""
import unittest

from jscope.taint import analyze_module_taint as amt


def n(code):
    return len(amt(code, "m").findings)


class TestTaintPrecision(unittest.TestCase):
    def test_deep_sibling_not_flagged(self):
        code = """
        const o = {}; o.a = {};
        o.a.b = location.hash;
        el.innerHTML = o.a.d;
        """
        self.assertEqual(n(code), 0)

    def test_deep_path_positive(self):
        code = """
        const o = {}; o.a = {};
        o.a.b = location.hash;
        el.innerHTML = o.a.b;
        """
        self.assertGreaterEqual(n(code), 1)

    def test_sanitized(self):
        code = "el.innerHTML = encodeURIComponent(location.hash);"
        self.assertEqual(n(code), 0)

    def test_constant(self):
        code = "const x = 'literal'; el.innerHTML = x;"
        self.assertEqual(n(code), 0)

    def test_string_method_preserves_taint(self):
        code = "el.innerHTML = location.hash.slice(1);"
        self.assertGreaterEqual(n(code), 1)

    def test_this_owner_cross_method(self):
        code = """
        class C {
          load() { this.data = location.hash; }
          render() { el.innerHTML = this.data; }
        }
        """
        self.assertGreaterEqual(n(code), 1)

    def test_untainted_sibling_field(self):
        code = """
        class C {
          load() { this.data = location.hash; }
          render() { el.innerHTML = this.other; }
        }
        """
        self.assertEqual(n(code), 0)

    def test_field_default_seed(self):
        code = """
        class C {
          url = location.hash;
          go() { location.href = this.url; }
        }
        """
        self.assertGreaterEqual(n(code), 1)

    def test_dompurify_clears_taint(self):
        code = "el.innerHTML = DOMPurify.sanitize(location.hash);"
        self.assertEqual(n(code), 0)

    def test_sanitizehtml_clears_taint(self):
        code = "el.innerHTML = sanitizeHtml(location.hash);"
        self.assertEqual(n(code), 0)

    def test_lodash_escape_clears_taint(self):
        code = "el.innerHTML = _.escape(location.hash);"
        self.assertEqual(n(code), 0)

    def test_unsanitized_still_flags(self):
        # sanity: without the sanitizer, the same sink IS flagged
        code = "el.innerHTML = location.hash;"
        self.assertGreaterEqual(n(code), 1)

    def test_urlsearchparams_get_propagates(self):
        code = """
        const p = new URLSearchParams(location.search);
        const note = p.get('note');
        el.innerHTML = note;
        """
        self.assertGreaterEqual(n(code), 1)

    def test_untainted_get_not_flagged(self):
        # .get() on a non-tainted container must not invent taint
        code = """
        const p = new URLSearchParams('a=1');
        el.innerHTML = p.get('a');
        """
        self.assertEqual(n(code), 0)


if __name__ == "__main__":
    unittest.main()
