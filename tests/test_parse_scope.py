import unittest

from jscope.core.parse import (parse, node_text, field, walk, string_value,
                               number_value)
from jscope.core.scope import build_scopes


class TestParse(unittest.TestCase):
    def test_subscript_vs_member(self):
        code = 'a.b; a["c"];'
        t = parse(code)
        types = {n.type for n in walk(t.root_node)}
        self.assertIn("member_expression", types)
        self.assertIn("subscript_expression", types)

    def test_string_value_escapes(self):
        code = r'const x = "a\nbA";'
        t = parse(code)
        for n in walk(t.root_node):
            if n.type == "string":
                self.assertEqual(string_value(n, code.encode()), "a\nbA")
                return
        self.fail("no string node")

    def test_template_static_only(self):
        code = "const x = `ab`; const y = `a${b}c`;"
        t = parse(code)
        vals = [string_value(n, code.encode()) for n in walk(t.root_node)
                if n.type == "template_string"]
        self.assertIn("ab", vals)
        self.assertIn(None, vals)  # dynamic template not static

    def test_number_hex(self):
        code = "const x = 0x1f;"
        t = parse(code)
        for n in walk(t.root_node):
            if n.type == "number":
                self.assertEqual(number_value(n, code.encode()), 31.0)
                return


class TestScope(unittest.TestCase):
    def test_function_params_declared_in_function_scope(self):
        code = "function f(a, b){ return a; }"
        t = parse(code)
        src = code.encode()
        st = build_scopes(t.root_node, src)
        # find the `a` inside return
        for n in walk(t.root_node):
            if n.type == "return_statement":
                arg = n.named_children[0]
                binding = st.get_binding(arg, "a")
                self.assertIsNotNone(binding)
                return
        self.fail("no return")

    def test_var_hoist_vs_let(self):
        code = "function f(){ { let x = 1; } var y = 2; }"
        t = parse(code)
        src = code.encode()
        st = build_scopes(t.root_node, src)
        # y (var) is visible at function scope; x (let) only in block
        module = st.module_scope
        self.assertNotIn("y", module.bindings)  # inside f
        self.assertNotIn("x", module.bindings)

    def test_destructuring_binds_all(self):
        code = "const {a, b: c} = obj; const [d] = arr;"
        t = parse(code)
        src = code.encode()
        st = build_scopes(t.root_node, src)
        for name in ("a", "c", "d"):
            self.assertIn(name, st.module_scope.bindings, name)


if __name__ == "__main__":
    unittest.main()
