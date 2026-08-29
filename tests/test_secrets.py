"""Secrets analyzer unit tests (beyond the config.leak.js acceptance fixture)."""
import unittest

from jscope.secrets import extract_from_code as E

AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"  # canonical AWS example


def types(findings):
    return {f["type"] for f in findings}


def by_type(findings):
    return {f["type"]: f for f in findings}


class TestAwsPairing(unittest.TestCase):
    def test_pair_escalates_both_to_critical(self):
        code = (f"const id='AKIAIOSFODNN7EXAMPLE';\n"
                f"const sk='{AWS_SECRET}';\n")
        bt = by_type(E(code, "m"))
        self.assertEqual(bt["aws-access-key-id"]["severity"], "critical")
        self.assertEqual(bt["aws-secret-access-key"]["severity"], "critical")

    def test_lone_id_stays_high(self):
        bt = by_type(E("const k='AKIAIOSFODNN7EXAMPLE';", "m"))
        self.assertEqual(bt["aws-access-key-id"]["severity"], "high")
        self.assertNotIn("aws-secret-access-key", bt)

    def test_secret_by_name_without_id(self):
        code = f"const awsSecretAccessKey='{AWS_SECRET}';"
        bt = by_type(E(code, "m"))
        self.assertIn("aws-secret-access-key", bt)
        self.assertEqual(bt["aws-secret-access-key"]["severity"], "high")

    def test_sha1_hex_not_flagged_even_with_id(self):
        # 40-char hex hash must not be mistaken for a secret key.
        code = ("const id='AKIAIOSFODNN7EXAMPLE';\n"
                "const commit='da39a3ee5e6b4b0d3255bfef95601890afd80709';\n")
        self.assertNotIn("aws-secret-access-key", types(E(code, "m")))

    def test_bare_secret_no_context_not_flagged(self):
        # 40-char base64 with no id and no name hint -> too FP-prone, skip.
        code = f"const x='{AWS_SECRET}';"
        self.assertNotIn("aws-secret-access-key", types(E(code, "m")))

    def test_placeholder_secret_not_paired(self):
        code = ("const id='AKIAIOSFODNN7EXAMPLE';\n"
                "const sk='xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx';\n")
        self.assertNotIn("aws-secret-access-key", types(E(code, "m")))


if __name__ == "__main__":
    unittest.main()
