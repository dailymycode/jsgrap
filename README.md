# jsgrap

<p align="center">
  <img src="assets/jsgrap-avatar.svg" width="200" alt="jsgrap logo">
</p>

A fast, concurrent, zero-dependency Python 3 tool for discovering and downloading JavaScript (`.js`, `.mjs`, `.cjs`) files from websites.

> **Legal notice:** Use this tool only on targets you are authorized to assess, such as your own applications, approved penetration tests, or in-scope bug bounty programs.

## Features

- Extracts JavaScript URLs from `<script src="...">`, `<link rel="preload" as="script">`, `<link rel="modulepreload">`, and `<link rel="prefetch" as="script">` elements.
- `--deep` discovers embedded chunk and dynamic JavaScript paths in HTML and downloaded scripts.
- `--crawl` follows same-site links and collects JavaScript from linked pages.
- `--sourcemaps` downloads `.js.map` files referenced by `//# sourceMappingURL=...` comments or `SourceMap` / `X-SourceMap` headers.
- `--save-inline` saves inline `<script>` blocks.
- `--dedupe` skips writing files with duplicate SHA-256 hashes.
- `--proxy` and `-k` support routing traffic through Burp Suite / OWASP ZAP and testing with self-signed certificates.
- `--retries` retries transient network errors and HTTP 429/5xx responses.
- Writes `urls.txt` and a detailed `manifest.json` containing status codes, sizes, SHA-256 hashes, third-party indicators, source map URLs, and errors.
- `jsanalyze.py` scans embedded `sourcesContent` in source maps and reports possible secrets, endpoints, URLs, cloud references, and other findings.
- `jsanalyze.py --json` outputs machine-readable JSON.

## Requirements

- Python 3.8+ (no additional packages required)

## Usage

Basic scan:

```bash
python3 jsgrap.py -u https://target.example
```

Deep discovery, crawling, source maps, and inline scripts:

```bash
python3 jsgrap.py -u https://target.example --crawl --max-pages 25 --deep --sourcemaps --save-inline --dedupe -o ./output
```

Restrict JavaScript downloads to the target domain and its subdomains:

```bash
python3 jsgrap.py -u https://target.example --same-origin
```

List JavaScript URLs without downloading:

```bash
python3 jsgrap.py -u https://target.example --dry-run
```

Read multiple targets from a file:

```bash
python3 jsgrap.py -f targets.txt -t 15 --delay 0.1
```

Use an authorized session and a Burp proxy:

```bash
python3 jsgrap.py -u https://target.example \
  -H "Authorization: Bearer TOKEN" \
  --cookie "session=abc123" \
  --proxy http://127.0.0.1:8080 -k
```

Exclude unwanted URLs, such as analytics scripts:

```bash
python3 jsgrap.py -u https://target.example --exclude "google-analytics|googletagmanager"
```

Analyze downloaded scripts and source maps:

```bash
python3 jsanalyze.py ./js_dump/target.example --include-sinks --include-comments
python3 jsanalyze.py ./js_dump/target.example --json > report.json
```

## Local Web Interface

Start the local interface from the project directory:

```bash
python3 webapp.py
```

It opens `http://127.0.0.1:8765` in your browser. The interface runs scans on your computer, restricts JavaScript collection to the target site and its subdomains, and uses two workers with a short request delay. Optional controls enable deep chunk discovery, source map downloads, inline script saving, and comment analysis. After a scan, download all assets and reports as a ZIP or download the analysis and manifest separately. Scan output is stored under `web_runs/`, which is ignored by Git.

## Output

```text
js_dump/target.example/
├── target.example/
│   ├── static/js/app.js
│   ├── static/js/app.js.map
│   └── _inline/index_inline_1.js
├── urls.txt
└── manifest.json
```
