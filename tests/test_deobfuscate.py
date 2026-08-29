import unittest

from jscope.core.deobfuscate import deobfuscate


class TestDeobfuscate(unittest.TestCase):
    def test_constant_fold(self):
        out = deobfuscate('var u = "ab" + "cd" + "ef";')
        self.assertIn('"abcdef"', out)

    def test_member_normalize(self):
        out = deobfuscate('a["b"].c;')
        self.assertIn("a.b", out)

    def test_member_normalize_skips_nonident(self):
        out = deobfuscate('a["b-c"];')
        self.assertIn('["b-c"]', out)  # not identifier-safe -> untouched

    def test_string_array_decode(self):
        code = (
            "var _a = ['alert', 'hello', 'world'];\n"
            "function _d(i){ return _a[i - 0]; }\n"
            "var x = _d(1);\n"
        )
        out = deobfuscate(code)
        self.assertIn('"hello"', out)

    def test_string_array_offset(self):
        code = (
            "var _a = ['x', 'secret', 'y'];\n"
            "function _d(i){ return _a[i - 10]; }\n"
            "var s = _d(11);\n"
        )
        out = deobfuscate(code)
        self.assertIn('"secret"', out)

    def test_string_array_alias(self):
        code = (
            "var _a = ['x', 'ping', 'y'];\n"
            "function _d(i){ return _a[i]; }\n"
            "var _b = _d;\n"
            "var v = _b(1);\n"
        )
        self.assertIn('"ping"', deobfuscate(code))

    def test_string_array_getter(self):
        code = (
            "function _g(){ const arr = ['zero','flag','two']; "
            "_g = function(){ return arr; }; return _g(); }\n"
            "function _d(i){ const a = _g(); return a[i - 0]; }\n"
            "var x = _d(1);\n"
        )
        self.assertIn('"flag"', deobfuscate(code))

    def test_string_array_self_reassigning(self):
        # obfuscator.io shape: getter + self-reassigning decoder + separate
        # `param = param - K` reassignment before the array index.
        code = (
            "function _g(){ const _arr = ['aaa','TARGET','ccc']; "
            "_g = function(){ return _arr; }; return _g(); }\n"
            "function _d(_p1,_p2){ const _a = _g(); "
            "_d = function(_x,_y){ _x = _x - 0; let _r = _a[_x]; return _r; }; "
            "return _d(_p1,_p2); }\n"
            "var v = _d(1);\n"
        )
        self.assertIn('"TARGET"', deobfuscate(code))

    def test_bail_on_rc4_decoder(self):
        # decoder that base64/RC4-decodes must be left inert (never guess).
        code = (
            "var _a = ['YWFh', 'YmJi'];\n"
            "function _d(i){ var s = _a[i]; return atob(s); }\n"
            "var x = _d(0);\n"
        )
        out = deobfuscate(code)
        self.assertIn("_d(0)", out)  # untouched

    def test_bail_on_rotated_array(self):
        # rotation IIFE present -> must be inert (no guessed decode)
        code = (
            "var _a = ['a','b','c'];\n"
            "(function(arr, n){ while(--n){ arr.push(arr.shift()); } })(_a, 3);\n"
            "function _d(i){ return _a[i]; }\n"
            "var x = _d(0);\n"
        )
        out = deobfuscate(code)
        self.assertIn("_d(0)", out)  # left untouched

    def test_inert_on_plain_code(self):
        code = "const x = fetch('/api');"
        self.assertEqual(deobfuscate(code), code)


if __name__ == "__main__":
    unittest.main()
