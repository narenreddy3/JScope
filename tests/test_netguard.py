import unittest

from jscope.netguard import is_internal, check_url, BlockedTarget


class TestNetguard(unittest.TestCase):
    def test_loopback_and_private_literals(self):
        for url in ("http://127.0.0.1/", "http://10.0.0.5/x",
                    "http://192.168.1.1/", "http://172.16.0.1/",
                    "http://[::1]/", "http://0.0.0.0/"):
            self.assertTrue(is_internal(url), url)

    def test_cloud_metadata(self):
        self.assertTrue(is_internal("http://169.254.169.254/latest/meta-data/"))
        self.assertTrue(is_internal("http://metadata.google.internal/"))
        self.assertTrue(is_internal("http://foo.internal/"))
        self.assertTrue(is_internal("http://printer.local/"))

    def test_public_literal_ip_allowed(self):
        # 8.8.8.8 is public — not internal (no DNS needed for a literal IP)
        self.assertFalse(is_internal("http://8.8.8.8/"))

    def test_check_url_raises(self):
        with self.assertRaises(BlockedTarget):
            check_url("http://169.254.169.254/", allow_internal=False)

    def test_allow_internal_bypasses(self):
        check_url("http://127.0.0.1:8000/", allow_internal=True)  # no raise


if __name__ == "__main__":
    unittest.main()
