import tempfile
import unittest
import zipfile
from pathlib import Path

from webapp import _create_bundle, validate_target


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


class ResultBundleTests(unittest.TestCase):
    def test_bundle_includes_downloads_and_analysis_reports(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            run_dir = Path(temp_dir)
            download_dir = run_dir / "download"
            analysis_dir = run_dir / "analysis"
            download_dir.mkdir()
            analysis_dir.mkdir()
            (download_dir / "app.js").write_text("console.log('test')", encoding="utf-8")
            (analysis_dir / "analysis.json").write_text("{}", encoding="utf-8")

            bundle = _create_bundle(run_dir, download_dir, analysis_dir)

            with zipfile.ZipFile(bundle) as archive:
                self.assertEqual(
                    set(archive.namelist()),
                    {"download/app.js", "analysis/analysis.json"},
                )


if __name__ == "__main__":
    unittest.main()
