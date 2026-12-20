#!/usr/bin/env python3
"""
jsanalyze - İndirilen JavaScript/source map dosyaları üzerinde statik analiz yaparak
API endpoint'lerini, URL'leri, cloud bucket referanslarını ve olası gömülü sırları
(secret/token/key) tespit eden araç.

Sadece yetkili olduğunuz (kendi uygulamalarınız, izinli sızma testi veya bug bounty
kapsamındaki) dosya ve hedeflerde kullanınız.
"""

from __future__ import annotations

import argparse
import base64
import json
import math
import re
import sys
import urllib.parse
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

VERSION = "1.0.0"

SCANNABLE_EXTENSIONS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".map", ".json", ".html", ".htm"}

# Gürültülü/dokümantasyon URL host'ları (varsayılan olarak filtrelenir)
NOISY_HOSTS = (
    "www.w3.org",
    "w3.org",
    "schema.org",
    "xmlns.com",
    "json-schema.org",
    "mozilla.org",
    "developer.mozilla.org",
    "reactjs.org",
    "react.dev",
    "vuejs.org",
    "angular.io",
    "npmjs.com",
    "unpkg.com",
    "example.com",
    "example.org",
    "example.invalid",
    "localhost",
    "127.0.0.1",
)

STATIC_EXT_NOISE = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
    ".css", ".scss", ".less", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".mp3", ".wav", ".avi", ".mov", ".pdf", ".map",
)

PLACEHOLDER_WORDS = (
    "example", "sample", "placeholder", "your_", "your-", "changeme",
    "replace_me", "insert_", "dummy", "fake_", "test_key", "xxxx",
    "000000", "123456", "abcdef", "undefined", "null", "todo", "fixme",
    "process.env", "env.", "<", ">", "${", "{{",
)

# (rule_id, severity, compiled_regex, group_index, needs_entropy)
SECRET_RULES: List[Tuple[str, str, re.Pattern[str], int, bool]] = [
    ("aws_access_key_id", "high", re.compile(r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"), 1, False),
    ("google_api_key", "high", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"), 1, False),
    ("google_oauth_client_id", "info", re.compile(r"\b([0-9]{10,}-[0-9a-z]{20,}\.apps\.googleusercontent\.com)\b"), 1, False),
    ("stripe_secret_key", "critical", re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{20,})\b"), 1, False),
    ("stripe_publishable_key", "info", re.compile(r"\b(pk_live_[0-9A-Za-z]{20,})\b"), 1, False),
    ("stripe_test_key", "low", re.compile(r"\b((?:sk|rk|pk)_test_[0-9A-Za-z]{20,})\b"), 1, False),
    ("github_token", "critical", re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{60,})\b"), 1, False),
    ("gitlab_token", "critical", re.compile(r"\b(glpat-[0-9A-Za-z\-_]{20,})\b"), 1, False),
    ("slack_token", "critical", re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,})\b"), 1, False),
    ("slack_webhook", "high", re.compile(r"(https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]+)"), 1, False),
    ("discord_webhook", "high", re.compile(r"(https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/[0-9]+/[0-9A-Za-z_\-]+)"), 1, False),
    ("sendgrid_api_key", "critical", re.compile(r"\b(SG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43})\b"), 1, False),
    ("twilio_account_sid", "medium", re.compile(r"\b(AC[0-9a-f]{32})\b"), 1, False),
    ("mailgun_api_key", "high", re.compile(r"\b(key-[0-9a-f]{32})\b"), 1, False),
    ("private_key_block", "critical", re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)"), 1, False),
    ("bearer_token_hardcoded", "high", re.compile(r"""["'`]Bearer\s+([A-Za-z0-9\-._~+/]{20,}=*)["'`]"""), 1, True),
    ("jwt_token", "medium", re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"), 1, False),
    ("openai_api_key", "critical", re.compile(r"\b((?:sk-[A-Za-z0-9]{20,}|sk-proj-[A-Za-z0-9_-]{20,}))\b"), 1, False),
    ("anthropic_api_key", "critical", re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{20,})\b"), 1, False),
    ("npm_token", "critical", re.compile(r"\b(npm_[A-Za-z0-9]{36,})\b"), 1, False),
    ("huggingface_token", "high", re.compile(r"\b(hf_[A-Za-z0-9]{20,})\b"), 1, False),
    (
        "generic_secret_assignment",
        "medium",
        re.compile(
            r"""(?i)\b(?:api[_-]?key|apikey|client[_-]?secret|app[_-]?secret|auth[_-]?token|access[_-]?token|secret[_-]?key|private[_-]?key|password|passwd|db[_-]?pass)\b\s*[:=]\s*["'`]([^"'`\s\\]{12,128})["'`]"""
        ),
        1,
        True,
    ),
]

# Cloud bucket / depolama desenleri
CLOUD_RULES: List[Tuple[str, re.Pattern[str]]] = [
    ("aws_s3", re.compile(r"https?://[a-z0-9.\-]+\.s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com[^\s\"'`<>()\\]*", re.IGNORECASE)),
    ("aws_s3_path", re.compile(r"https?://s3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com/[a-z0-9.\-_]+[^\s\"'`<>()\\]*", re.IGNORECASE)),
    ("aws_cloudfront", re.compile(r"https?://[a-z0-9]+\.cloudfront\.net[^\s\"'`<>()\\]*", re.IGNORECASE)),
    ("gcs_bucket", re.compile(r"https?://storage\.googleapis\.com/[a-z0-9.\-_]+[^\s\"'`<>()\\]*", re.IGNORECASE)),
    ("azure_blob", re.compile(r"https?://[a-z0-9]+\.blob\.core\.windows\.net[^\s\"'`<>()\\]*", re.IGNORECASE)),
    ("firebase", re.compile(r"https?://[a-z0-9\-]+\.(?:firebaseio\.com|firebasestorage\.app)[^\s\"'`<>()\\]*", re.IGNORECASE)),
]

# İstemci tarafı HTTP çağrıları (fetch, axios, XHR)
HTTP_CALL_RE = re.compile(
    r"""(?ix)
    (?:
        \bfetch\s*\(\s*["'`]([^"'`\s]{1,300})["'`]
        |
        \baxios\s*\.\s*(?:get|post|put|patch|delete|head|options)\s*\(\s*["'`]([^"'`\s]{1,300})["'`]
        |
        \.\s*open\s*\(\s*["'`](?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["'`]\s*,\s*["'`]([^"'`\s]{1,300})["'`]
    )
    """
)

# API / uygulama yollarını yakalayan regex
ENDPOINT_PATH_RE = re.compile(
    r"""(?ix)
    ["'`]
    (
        /(?:api|v[0-9]+|graphql|gql|rest|oauth[0-9]?|auth|login|logout|signup|register|
           token|refresh|session|admin|internal|private|debug|webhook|webhooks|
           upload|uploads|download|export|import|users?|account|billing|payment|
           payments|checkout|orders?|config|settings|health|status|metrics|
           swagger|openapi|docs|rpc|ws|wss)
        (?:/[A-Za-z0-9._\-:{}$~%+]+)*
        (?:\?[A-Za-z0-9._\-=&{}$%+]*)?
    )
    ["'`]
    """
)

URL_RE = re.compile(
    r"""\b((?:https?|wss?)://[A-Za-z0-9.\-]+(?::[0-9]{1,5})?(?:/[^\s"'`<>()\\{}\[\]]*)?)""",
    re.IGNORECASE,
)

EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,12})\b")

COMMENT_HINT_RE = re.compile(
    r"(?://[^\n]*(?:TODO|FIXME|HACK|SECRET|PASSWORD|TOKEN|KEY|TEMP|DEBUG|ADMIN|INTERNAL)[^\n]*)",
    re.IGNORECASE,
)

SINK_RULES: List[Tuple[str, re.Pattern[str]]] = [
    ("eval", re.compile(r"\beval\s*\(")),
    ("new_function", re.compile(r"\bnew\s+Function\s*\(")),
    ("inner_html", re.compile(r"\.innerHTML\s*=")),
    ("outer_html", re.compile(r"\.outerHTML\s*=")),
    ("document_write", re.compile(r"\bdocument\.write(?:ln)?\s*\(")),
    ("dangerously_set_inner_html", re.compile(r"\bdangerouslySetInnerHTML\b")),
    ("post_message_listener", re.compile(r"""addEventListener\s*\(\s*["'`]message["'`]""")),
]


@dataclass
class Finding:
    category: str  # "secret", "cloud", "endpoint", "url", "email", "comment", "sink"
    rule: str
    severity: str  # "critical", "high", "medium", "low", "info"
    value: str
    file: str
    line: int
    column: int
    snippet: str
    redacted: bool = False


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_placeholder(value: str) -> bool:
    low = value.lower()
    if any(word in low for word in PLACEHOLDER_WORDS):
        return True
    # Tamamen aynı karakter veya çok düşük çeşitlilik
    if len(set(value)) <= 3:
        return True
    return False


def is_valid_jwt(token: str) -> bool:
    parts = token.split(".")
    if len(parts) != 3:
        return False
    try:
        header_b64 = parts[0] + "=" * ((4 - len(parts[0]) % 4) % 4)
        header = json.loads(base64.urlsafe_b64decode(header_b64.encode("ascii")).decode("utf-8"))
        return isinstance(header, dict) and ("alg" in header or "typ" in header)
    except Exception:
        return False


def mask_value(value: str) -> str:
    if value.startswith("-----BEGIN"):
        return value
    if len(value) <= 10:
        return value[:2] + "*" * max(len(value) - 2, 1)
    return f"{value[:4]}...{value[-4:]}"


def build_line_index(text: str) -> List[int]:
    """Her satırın başlangıç karakter offset listesini döner (1-tabanlı satır için)."""
    offsets = [0]
    pos = text.find("\n")
    while pos != -1:
        offsets.append(pos + 1)
        pos = text.find("\n", pos + 1)
    return offsets


def offset_to_line_col(offsets: List[int], index: int) -> Tuple[int, int]:
    lo, hi = 0, len(offsets) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        if offsets[mid] <= index:
            lo = mid + 1
        else:
            hi = mid - 1
    line_idx = max(hi, 0)
    return line_idx + 1, index - offsets[line_idx] + 1


def make_snippet(text: str, start: int, end: int, radius: int = 40, mask_secret: Optional[str] = None) -> str:
    s = max(0, start - radius)
    e = min(len(text), end + radius)
    raw = text[s:e].replace("\r", " ").replace("\n", " ").strip()
    if mask_secret:
        raw = raw.replace(mask_secret, mask_value(mask_secret))
    return raw


def clean_endpoint(raw: str) -> Optional[str]:
    ep = raw.strip()
    if not ep or ep.startswith("//"):
        return None
    if ep.startswith(("http://", "https://", "ws://", "wss://")):
        return ep
    if not ep.startswith("/"):
        return None
    if len(ep) > 250 or any(ch in ep for ch in (" ", "\n", "\t", "\\")):
        return None
    path_only = ep.split("?", 1)[0].lower()
    if path_only.endswith(STATIC_EXT_NOISE):
        return None
    # Sadece "/" veya "//" gibi anlamsız yolları ele
    if path_only in ("/", "/v"):
        return None
    return ep


def is_noisy_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").lower()
    except Exception:
        return True
    if not host:
        return True
    return any(host == h or host.endswith("." + h) for h in NOISY_HOSTS)


def iter_target_files(paths: Sequence[Path]) -> List[Path]:
    files: List[Path] = []
    for p in paths:
        if p.is_file():
            files.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if not child.is_file():
                    continue
                if child.name in ("manifest.json", "analysis.json", "urls.txt", "endpoints.txt", "urls_found.txt"):
                    continue
                if child.suffix.lower() in SCANNABLE_EXTENSIONS:
                    files.append(child)
    return files


def iter_source_map_sources(fpath: Path) -> Iterable[Tuple[str, str]]:
    """Source map'in gömülü sources/sourcesContent alanlarını analiz için verir."""
    if fpath.suffix.lower() != ".map":
        return
    try:
        payload = json.loads(fpath.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return
    if not isinstance(payload, dict):
        return
    sources = payload.get("sources")
    contents = payload.get("sourcesContent")
    if not isinstance(sources, list):
        return
    if not isinstance(contents, list):
        return
    for index, source_name in enumerate(sources):
        if index >= len(contents):
            break
        content = contents[index]
        if isinstance(source_name, str) and isinstance(content, str):
            yield str(source_name), content


def scan_text(
    text: str,
    file_label: str,
    show_secrets: bool = False,
    all_urls: bool = False,
    include_sinks: bool = False,
    include_comments: bool = False,
    max_file_matches_per_rule: int = 50,
) -> List[Finding]:
    findings: List[Finding] = []
    offsets = build_line_index(text)
    seen_file_keys: Set[Tuple[str, str, str]] = set()
    rule_counts: Counter[str] = Counter()

    def add(
        category: str,
        rule: str,
        severity: str,
        value: str,
        start: int,
        end: int,
        redact: bool = False,
    ) -> None:
        dedupe_key = (category, rule, value)
        if dedupe_key in seen_file_keys:
            return
        if rule_counts[rule] >= max_file_matches_per_rule:
            return
        seen_file_keys.add(dedupe_key)
        rule_counts[rule] += 1
        line, col = offset_to_line_col(offsets, start)
        display_val = value if (not redact or show_secrets) else mask_value(value)
        snippet = make_snippet(text, start, end, mask_secret=value if (redact and not show_secrets) else None)
        findings.append(
            Finding(
                category=category,
                rule=rule,
                severity=severity,
                value=display_val,
                file=file_label,
                line=line,
                column=col,
                snippet=snippet,
                redacted=bool(redact and not show_secrets),
            )
        )

    # 1. Secrets
    for rule_id, severity, pattern, grp, needs_entropy in SECRET_RULES:
        for m in pattern.finditer(text):
            val = m.group(grp)
            if rule_id == "jwt_token" and not is_valid_jwt(val):
                continue
            if rule_id in ("generic_secret_assignment", "bearer_token_hardcoded"):
                if is_placeholder(val):
                    continue
                if needs_entropy and shannon_entropy(val) < 3.4:
                    continue
            should_redact = severity in ("critical", "high", "medium")
            add("secret", rule_id, severity, val, m.start(grp), m.end(grp), redact=should_redact)

    # 2. Cloud buckets / services
    for rule_id, pattern in CLOUD_RULES:
        for m in pattern.finditer(text):
            val = m.group(0).rstrip(".,;:")
            add("cloud", rule_id, "low", val, m.start(), m.end())

    # 3. HTTP call endpoints (fetch/axios/XHR)
    for m in HTTP_CALL_RE.finditer(text):
        raw = next((g for g in m.groups() if g), "")
        ep = clean_endpoint(raw)
        if ep:
            add("endpoint", "http_call", "info", ep, m.start(), m.end())

    # 4. API-like relative paths
    for m in ENDPOINT_PATH_RE.finditer(text):
        ep = clean_endpoint(m.group(1))
        if ep:
            add("endpoint", "api_path", "info", ep, m.start(1), m.end(1))

    # 5. Full URLs
    for m in URL_RE.finditer(text):
        val = m.group(1).rstrip(".,;:")
        if not all_urls and is_noisy_url(val):
            continue
        add("url", "external_url", "info", val, m.start(1), m.end(1))

    # 6. Email addresses
    for m in EMAIL_RE.finditer(text):
        email = m.group(1)
        if email.lower().endswith((".png", ".jpg", ".svg", ".webp", ".js", ".css")):
            continue
        add("email", "email_address", "info", email, m.start(1), m.end(1))

    # 7. Optional comments
    if include_comments:
        for m in COMMENT_HINT_RE.finditer(text):
            val = m.group(0).strip()[:160]
            add("comment", "interesting_comment", "info", val, m.start(), m.end())

    # 8. Optional client-side sinks (defensive review)
    if include_sinks:
        for rule_id, pattern in SINK_RULES:
            for m in pattern.finditer(text):
                add("sink", rule_id, "info", m.group(0).strip(), m.start(), m.end())

    return findings


def analyze_paths(
    paths: Sequence[Path],
    output_dir: Optional[Path] = None,
    show_secrets: bool = False,
    all_urls: bool = False,
    include_sinks: bool = False,
    include_comments: bool = False,
) -> Dict[str, object]:
    files = iter_target_files(paths)
    all_findings: List[Finding] = []

    for fpath in files:
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        file_findings = scan_text(
            text=text,
            file_label=str(fpath),
            show_secrets=show_secrets,
            all_urls=all_urls,
            include_sinks=include_sinks,
            include_comments=include_comments,
        )
        all_findings.extend(file_findings)

        for source_name, source_text in iter_source_map_sources(fpath):
            source_findings = scan_text(
                text=source_text,
                file_label=f"{fpath}::{source_name}",
                show_secrets=show_secrets,
                all_urls=all_urls,
                include_sinks=include_sinks,
                include_comments=include_comments,
            )
            all_findings.extend(source_findings)

    # Kategorilere göre benzersiz değerler
    endpoints = sorted({f.value for f in all_findings if f.category == "endpoint"})
    urls = sorted({f.value for f in all_findings if f.category == "url"})
    clouds = sorted({f.value for f in all_findings if f.category == "cloud"})
    emails = sorted({f.value for f in all_findings if f.category == "email"})
    secrets = [f for f in all_findings if f.category == "secret"]
    sinks = [f for f in all_findings if f.category == "sink"]
    comments = [f for f in all_findings if f.category == "comment"]

    subdomains = sorted(
        {
            (urllib.parse.urlparse(u).hostname or "").lower()
            for u in urls + clouds
            if urllib.parse.urlparse(u).hostname
        }
    )

    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    secrets_sorted = sorted(secrets, key=lambda f: (severity_rank.get(f.severity, 9), f.rule, f.file, f.line))

    report: Dict[str, object] = {
        "version": VERSION,
        "summary": {
            "files_scanned": len(files),
            "secrets_found": len(secrets_sorted),
            "cloud_refs": len(clouds),
            "unique_endpoints": len(endpoints),
            "unique_urls": len(urls),
            "unique_hosts": len(subdomains),
            "emails": len(emails),
            "sinks": len(sinks),
            "comments": len(comments),
        },
        "secrets": [asdict(f) for f in secrets_sorted],
        "cloud_refs": clouds,
        "endpoints": endpoints,
        "urls": urls,
        "hosts": subdomains,
        "emails": emails,
        "sinks": [asdict(f) for f in sinks],
        "comments": [asdict(f) for f in comments],
        "findings": [asdict(f) for f in all_findings],
    }

    if output_dir:
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "analysis.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        (output_dir / "endpoints.txt").write_text(
            "\n".join(endpoints) + ("\n" if endpoints else ""), encoding="utf-8"
        )
        (output_dir / "urls_found.txt").write_text(
            "\n".join(urls) + ("\n" if urls else ""), encoding="utf-8"
        )

    return report


def print_summary(report: Dict[str, object], output_dir: Optional[Path] = None) -> None:
    s = report["summary"]
    secrets = report["secrets"]
    clouds = report["cloud_refs"]
    endpoints = report["endpoints"]

    print("\n--- ANALİZ ÖZETİ ---")
    print(f"Taranan dosya     : {s['files_scanned']}")
    print(f"Olası secret/key  : {s['secrets_found']}")
    print(f"Cloud referansı   : {s['cloud_refs']}")
    print(f"Benzersiz endpoint: {s['unique_endpoints']}")
    print(f"Benzersiz URL     : {s['unique_urls']}")
    print(f"Benzersiz host    : {s['unique_hosts']}")
    print(f"E-posta           : {s['emails']}")
    if s["sinks"]:
        print(f"DOM/JS sink       : {s['sinks']}")
    if s["comments"]:
        print(f"İlginç yorum      : {s['comments']}")

    if secrets:
        print("\n[!] Tespit edilen olası secret/key bulguları (ilk 20):")
        for item in secrets[:20]:
            tag = item["severity"].upper()
            print(f"  [{tag}] {item['rule']} -> {item['value']} ({item['file']}:{item['line']})")

    if clouds:
        print("\n[*] Cloud / storage referansları (ilk 15):")
        for ref in clouds[:15]:
            print(f"  - {ref}")

    if endpoints:
        print("\n[*] Keşfedilen endpoint'ler (ilk 25):")
        for ep in endpoints[:25]:
            print(f"  - {ep}")

    if output_dir:
        print(f"\n[+] Detaylı rapor : {(output_dir / 'analysis.json').resolve()}")
        print(f"[+] Endpoint list : {(output_dir / 'endpoints.txt').resolve()}")
        print(f"[+] URL listesi   : {(output_dir / 'urls_found.txt').resolve()}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="jsanalyze",
        description=(
            "İndirilen JS/source map dosyalarında API endpoint, URL, cloud bucket ve "
            "olası secret/token taraması yapar. Yalnızca yetkili hedeflerde kullanınız."
        ),
    )
    parser.add_argument("paths", nargs="+", help="Taranacak dosya veya klasör yolları")
    parser.add_argument("-o", "--output", help="Raporların yazılacağı klasör (varsayılan: ilk klasörün kendisi)")
    parser.add_argument("--show-secrets", action="store_true", help="Secret değerlerini maskelemeden tam göster")
    parser.add_argument("--all-urls", action="store_true", help="Gürültülü dokümantasyon/standart host URL'lerini de dahil et")
    parser.add_argument("--include-sinks", action="store_true", help="eval/innerHTML gibi istemci tarafı sink'leri de raporla")
    parser.add_argument("--include-comments", action="store_true", help="TODO/FIXME/DEBUG gibi ilginç yorum satırlarını da raporla")
    parser.add_argument("--json", action="store_true", dest="json_only", help="Özet yerine yalnızca analysis.json formatında JSON yaz")
    parser.add_argument("--version", action="version", version=f"jsanalyze {VERSION}")
    return parser


def main(argv: Optional[Iterable[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    target_paths = [Path(p) for p in args.paths]
    missing = [str(p) for p in target_paths if not p.exists()]
    if missing:
        print(f"[!] Bulunamayan yol(lar): {', '.join(missing)}", file=sys.stderr)
        return 1

    if args.output:
        out_dir = Path(args.output)
    elif len(target_paths) == 1 and target_paths[0].is_dir():
        out_dir = target_paths[0]
    else:
        out_dir = Path("js_analysis")

    report = analyze_paths(
        paths=target_paths,
        output_dir=out_dir,
        show_secrets=args.show_secrets,
        all_urls=args.all_urls,
        include_sinks=args.include_sinks,
        include_comments=args.include_comments,
    )
    if args.json_only:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0
    print_summary(report, out_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
