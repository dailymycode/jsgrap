import gzip
import json
import tempfile
import unittest
from pathlib import Path

from jsanalyze import iter_source_map_sources, scan_text
from jsgrap import decompress_body, extract_sourcemap_url, normalize_url, url_to_local_path


class JsGrabTests(unittest.TestCase):
    def test_normalize_url_protocol_relative_and_fragment(self):
        self.assertEqual(
            normalize_url("https://example.com/app/", "//cdn.example.com/a.js?v=1#chunk"),
            "https://cdn.example.com/a.js?v=1",
        )

    def test_decompress_gzip_body(self):
        original = b'console.log("test")'
        self.assertEqual(decompress_body(gzip.compress(original), "gzip"), original)

    def test_sourcemap_comment_and_header(self):
        js_url = "https://example.com/static/app.js"
        self.assertEqual(
            extract_sourcemap_url("console.log(1);\n//# sourceMappingURL=app.js.map", js_url, {}),
            "https://example.com/static/app.js.map",
        )
        self.assertEqual(
            extract_sourcemap_url("", js_url, {"sourcemap": "/maps/app.js.map"}),
            "https://example.com/maps/app.js.map",
        )

    def test_url_to_local_path_is_safe_and_query_unique(self):
        path = url_to_local_path(
            Path("/tmp/output"),
            "https://example.com/../../assets/app.js?v=1",
        )
        self.assertNotIn("..", path.parts)
        self.assertTrue(path.name.startswith("app__"))
        self.assertTrue(path.name.endswith(".js"))


class JsAnalyzeTests(unittest.TestCase):
    def test_source_map_embedded_sources(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            map_path = Path(temp_dir) / "app.js.map"
            map_path.write_text(
                json.dumps({
                    "sources": ["src/app.ts", "src/api.ts"],
                    "sourcesContent": ["const token = 'hf_dummy';", "fetch('/api/users')"],
                }),
                encoding="utf-8",
            )
            sources = list(iter_source_map_sources(map_path))
            self.assertEqual(sources[0][0], "src/app.ts")
            self.assertIn("/api/users", sources[1][1])

    def test_endpoint_and_sink_scanning(self):
        findings = scan_text(
            "fetch('/api/users'); element.innerHTML = input;",
            "app.js",
            include_sinks=True,
        )
        categories = {(finding.category, finding.rule) for finding in findings}
        self.assertIn(("endpoint", "http_call"), categories)
        self.assertIn(("sink", "inner_html"), categories)

    def test_secret_is_redacted_by_default(self):
        findings = scan_text(
            "const apiKey = 'K7mP2nV9xQ4rT6wY8sB1cD3eF5gH';",
            "app.js",
        )
        secret = next(finding for finding in findings if finding.category == "secret")
        self.assertTrue(secret.redacted)
        self.assertNotEqual(secret.value, "K7mP2nV9xQ4rT6wY8sB1cD3eF5gH")


if __name__ == "__main__":
    unittest.main()
