import unittest

from webapp import validate_target


class TargetValidationTests(unittest.TestCase):
    def test_adds_https_when_scheme_is_missing(self):
        self.assertEqual(validate_target("example.com"), "https://example.com/")

    def test_keeps_path_and_query_but_removes_fragment(self):
        self.assertEqual(
            validate_target("https://example.com/app?q=1#section"),
            "https://example.com/app?q=1",
        )

    def test_rejects_non_http_schemes(self):
        with self.assertRaises(ValueError):
            validate_target("file:///etc/passwd")

    def test_rejects_credentials_and_malformed_ports(self):
        for value in ("https://user:pass@example.com", "https://example.com:99999"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_target(value)

    def test_rejects_whitespace(self):
        with self.assertRaises(ValueError):
            validate_target("https://example.com/with space")


if __name__ == "__main__":
    unittest.main()
