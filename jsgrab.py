#!/usr/bin/env python3
"""
jsgrab - Web sitelerindeki JavaScript dosyalarını toplu olarak keşfetme ve indirme aracı.

Sadece yetkili olduğunuz (kendi siteleriniz, izinli penetrasyon testi veya bug bounty
kapsamındaki) hedeflerde kullanınız.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import gzip
import hashlib
import json
import os
import posixpath
import re
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import asdict, dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

VERSION = "1.0.0"
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/128.0.0.0 Safari/537.36"
)

JS_EXTENSIONS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx")
SKIP_SCHEMES = ("javascript:", "data:", "blob:", "mailto:", "tel:", "about:", "#")

# HTML veya JS içindeki gömülü/dinamik JS URL'lerini yakalamak için regex
EMBEDDED_JS_RE = re.compile(
    r"""(?x)
    ["'`(]
    (
        (?:https?:)?//[^\s"'`<>()\\]+?\.(?:mjs|cjs|js)(?:\?[^\s"'`<>()\\]*)?
        |
        /(?!/)[^\s"'`<>()\\]+?\.(?:mjs|cjs|js)(?:\?[^\s"'`<>()\\]*)?
        |
        \.\.?/[^\s"'`<>()\\]+?\.(?:mjs|cjs|js)(?:\?[^\s"'`<>()\\]*)?
    )
    """,
    re.IGNORECASE,
)

SOURCEMAP_COMMENT_RE = re.compile(
    r"(?://|/\*)[#@]\s*sourceMappingURL=([^\s*]+)",
    re.IGNORECASE,
)


@dataclass
class AssetRecord:
    url: str
    asset_type: str  # "script", "inline", "sourcemap"
    source_page: str
    third_party: bool = False
    status_code: Optional[int] = None
    content_type: Optional[str] = None
    size_bytes: int = 0
    sha256: Optional[str] = None
    local_path: Optional[str] = None
    duplicate_of: Optional[str] = None
    sourcemap_url: Optional[str] = None
    error: Optional[str] = None


class PageParser(HTMLParser):
    """HTML içinden script, preload, modulepreload, inline script ve linkleri çıkarır."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.script_urls: List[str] = []
        self.page_links: List[str] = []
        self.inline_scripts: List[str] = []
        self._in_script = False
        self._current_script_has_src = False
        self._current_inline_parts: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_lower = tag.lower()
        attr_map = {k.lower(): (v or "").strip() for k, v in attrs}

        if tag_lower == "script":
            src = attr_map.get("src")
            self._in_script = True
            self._current_script_has_src = bool(src)
            self._current_inline_parts = []
            if src:
                self.script_urls.append(src)
        elif tag_lower == "link":
            rel = attr_map.get("rel", "").lower()
            rel_tokens = set(rel.split())
            as_attr = attr_map.get("as", "").lower()
            href = attr_map.get("href")
            if href and (
                "modulepreload" in rel_tokens
                or ("preload" in rel_tokens and as_attr == "script")
                or ("prefetch" in rel_tokens and as_attr == "script")
            ):
                self.script_urls.append(href)
        elif tag_lower == "a":
            href = attr_map.get("href")
            if href:
                self.page_links.append(href)

    def handle_data(self, data: str) -> None:
        if self._in_script and not self._current_script_has_src:
            self._current_inline_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_script:
            if not self._current_script_has_src:
                content = "".join(self._current_inline_parts).strip()
                if content:
                    self.inline_scripts.append(content)
            self._in_script = False
            self._current_script_has_src = False
            self._current_inline_parts = []


def normalize_url(base_url: str, raw_url: str) -> Optional[str]:
    """Göreli veya protokol-bağımsız URL'yi mutlak HTTP(S) URL'sine çevirir."""
    if not raw_url:
        return None
    cleaned = raw_url.strip()
    lower = cleaned.lower()
    if any(lower.startswith(prefix) for prefix in SKIP_SCHEMES):
        return None
    # HTML/JS escape artıklarını temizle
    cleaned = cleaned.replace("\\/", "/")
    if cleaned.startswith("//"):
        base_scheme = urllib.parse.urlparse(base_url).scheme or "https"
        cleaned = f"{base_scheme}:{cleaned}"
    absolute = urllib.parse.urljoin(base_url, cleaned)
    parsed = urllib.parse.urlparse(absolute)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    # Fragment (#...) kısmını kaldır
    normalized = urllib.parse.urlunparse(parsed._replace(fragment=""))
    return normalized


def is_same_site(url: str, root_hosts: Set[str], allow_subdomains: bool = True) -> bool:
    """URL'nin hedef host veya alt alan adına ait olup olmadığını kontrol eder."""
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    if not host:
        return False
    for root in root_hosts:
        root_l = root.lower()
        if host == root_l:
            return True
        if allow_subdomains and host.endswith("." + root_l):
            return True
    return False


def looks_like_js_url(url: str) -> bool:
    path = urllib.parse.urlparse(url).path.lower()
    return path.endswith(JS_EXTENSIONS)


def sanitize_segment(name: str) -> str:
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name)
    name = name.strip("._") or "file"
    if len(name) > 120:
        digest = hashlib.sha1(name.encode("utf-8", errors="ignore")).hexdigest()[:8]
        stem, ext = os.path.splitext(name)
        name = f"{stem[:100]}_{digest}{ext[:10]}"
    return name


def url_to_local_path(base_dir: Path, url: str, default_ext: str = ".js") -> Path:
    """URL'yi güvenli ve çakışmayan yerel dosya yoluna dönüştürür."""
    parsed = urllib.parse.urlparse(url)
    host_dir = sanitize_segment(parsed.netloc.replace(":", "_"))
    raw_path = urllib.parse.unquote(parsed.path or "/")
    norm_path = posixpath.normpath(raw_path).lstrip("/")

    parts = [sanitize_segment(p) for p in norm_path.split("/") if p and p not in (".", "..")]
    if not parts:
        parts = [f"index{default_ext}"]

    filename = parts[-1]
    if default_ext == ".map":
        if not filename.endswith(".map"):
            filename = f"{filename}.map"
    elif not any(filename.lower().endswith(ext) for ext in JS_EXTENSIONS):
        filename = f"{filename}{default_ext}"

    if parsed.query:
        qhash = hashlib.sha1(parsed.query.encode("utf-8", errors="ignore")).hexdigest()[:8]
        stem, ext = os.path.splitext(filename)
        filename = f"{stem}__{qhash}{ext}"

    parts[-1] = filename
    return base_dir / host_dir / Path(*parts)


def decompress_body(data: bytes, content_encoding: str) -> bytes:
    enc = (content_encoding or "").lower()
    try:
        if "gzip" in enc:
            return gzip.decompress(data)
        if "deflate" in enc:
            try:
                return zlib.decompress(data)
            except zlib.error:
                return zlib.decompress(data, -zlib.MAX_WBITS)
    except Exception:
        return data
    return data


def decode_text(data: bytes, content_type: str = "") -> str:
    charset = "utf-8"
    match = re.search(r"charset=([A-Za-z0-9._-]+)", content_type or "", re.IGNORECASE)
    if match:
        charset = match.group(1)
    try:
        return data.decode(charset, errors="replace")
    except LookupError:
        return data.decode("utf-8", errors="replace")


def extract_embedded_js_urls(text: str, base_url: str) -> List[str]:
    found: List[str] = []
    for match in EMBEDDED_JS_RE.finditer(text):
        candidate = match.group(1)
        normalized = normalize_url(base_url, candidate)
        if normalized and looks_like_js_url(normalized):
            found.append(normalized)
    return found


def extract_sourcemap_url(js_text: str, js_url: str, headers: Dict[str, str]) -> Optional[str]:
    header_map = headers.get("sourcemap") or headers.get("x-sourcemap")
    if header_map:
        return normalize_url(js_url, header_map)
    # Son 2048 karaktere ve baştaki yorumlara bakmak genelde yeterlidir ama tüm eşleşmelerde sonuncusu geçerlidir
    matches = list(SOURCEMAP_COMMENT_RE.finditer(js_text))
    if matches:
        raw_map = matches[-1].group(1).strip()
        if not raw_map.lower().startswith("data:"):
            return normalize_url(js_url, raw_map)
    return None


class HttpClient:
    """Thread-safe basit HTTP istemcisi."""

    def __init__(
        self,
        timeout: int = 15,
        insecure: bool = False,
        proxy: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        delay: float = 0.0,
        max_bytes: int = 20 * 1024 * 1024,
        retries: int = 0,
    ) -> None:
        self.timeout = timeout
        self.headers = headers or {}
        self.delay = delay
        self.max_bytes = max_bytes
        self.retries = max(0, retries)
        self._rate_lock = threading.Lock()
        self._last_request_ts = 0.0

        handlers: List[urllib.request.BaseHandler] = []
        if proxy:
            handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))

        ctx = ssl.create_default_context()
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))

        self.opener = urllib.request.build_opener(*handlers)

    def _respect_delay(self) -> None:
        if self.delay <= 0:
            return
        with self._rate_lock:
            now = time.monotonic()
            wait = self.delay - (now - self._last_request_ts)
            if wait > 0:
                time.sleep(wait)
            self._last_request_ts = time.monotonic()

    def fetch(self, url: str) -> Tuple[Optional[int], Dict[str, str], bytes, Optional[str]]:
        last_status: Optional[int] = None
        last_headers: Dict[str, str] = {}
        last_error: Optional[str] = None

        for attempt in range(self.retries + 1):
            self._respect_delay()
            req = urllib.request.Request(url, headers=self.headers, method="GET")
            try:
                with self.opener.open(req, timeout=self.timeout) as resp:
                    status = resp.getcode()
                    raw_headers = {k.lower(): v for k, v in resp.headers.items()}
                    body = resp.read(self.max_bytes + 1)
                    if len(body) > self.max_bytes:
                        return status, raw_headers, b"", f"Dosya boyut limiti aşıldı (>{self.max_bytes} byte)"
                    body = decompress_body(body, raw_headers.get("content-encoding", ""))
                    return status, raw_headers, body, None
            except urllib.error.HTTPError as exc:
                last_status = exc.code
                last_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
                last_error = f"HTTP {exc.code}: {exc.reason}"
                if exc.code not in (429, 500, 502, 503, 504) or attempt >= self.retries:
                    break
            except urllib.error.URLError as exc:
                last_status = None
                last_headers = {}
                last_error = f"Bağlantı hatası: {exc.reason}"
                if attempt >= self.retries:
                    break
            except Exception as exc:
                last_status = None
                last_headers = {}
                last_error = str(exc)
                break

            if attempt < self.retries:
                time.sleep(min(2 ** attempt, 5))

        return last_status, last_headers, b"", last_error


class JSGrabber:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        headers = {
            "User-Agent": args.user_agent,
            "Accept": "*/*",
            "Accept-Encoding": "gzip, deflate",
            "Accept-Language": "tr-TR,tr;q=0.9,en-US;q=0.8,en;q=0.7",
        }
        for raw_header in args.header:
            if ":" not in raw_header:
                raise ValueError(f"Geçersiz header formatı (Anahtar: Değer olmalı): {raw_header}")
            k, v = raw_header.split(":", 1)
            headers[k.strip()] = v.strip()
        if args.cookie:
            headers["Cookie"] = args.cookie

        self.client = HttpClient(
            timeout=args.timeout,
            insecure=args.insecure,
            proxy=args.proxy,
            headers=headers,
            delay=args.delay,
            max_bytes=args.max_size_mb * 1024 * 1024,
            retries=args.retries,
        )
        self.exclude_re = re.compile(args.exclude, re.IGNORECASE) if args.exclude else None
        self.hash_index: Dict[str, str] = {}
        self.hash_lock = threading.Lock()
        self.records: List[AssetRecord] = []
        self.records_lock = threading.Lock()

    def _is_excluded(self, url: str) -> bool:
        return bool(self.exclude_re and self.exclude_re.search(url))

    def _add_record(self, rec: AssetRecord) -> None:
        with self.records_lock:
            self.records.append(rec)

    def _write_unique_file(self, target_path: Path, data: bytes) -> None:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_bytes(data)

    def _save_inline_scripts(
        self, page_url: str, inline_scripts: List[str], out_dir: Path, root_hosts: Set[str]
    ) -> None:
        parsed = urllib.parse.urlparse(page_url)
        host_dir = sanitize_segment(parsed.netloc.replace(":", "_"))
        page_slug = sanitize_segment((parsed.path or "index").strip("/").replace("/", "_") or "index")
        inline_dir = out_dir / host_dir / "_inline"
        for idx, code in enumerate(inline_scripts, start=1):
            raw = code.encode("utf-8", errors="replace")
            digest = hashlib.sha256(raw).hexdigest()
            rec = AssetRecord(
                url=f"{page_url}#inline-{idx}",
                asset_type="inline",
                source_page=page_url,
                third_party=not is_same_site(page_url, root_hosts),
                status_code=200,
                content_type="text/javascript",
                size_bytes=len(raw),
                sha256=digest,
            )
            file_path = inline_dir / f"{page_slug}_inline_{idx}.js"
            if self.args.dedupe:
                with self.hash_lock:
                    existing = self.hash_index.get(digest)
                    if existing:
                        rec.duplicate_of = existing
                    else:
                        self.hash_index[digest] = str(file_path)
                        rec.local_path = str(file_path)
            else:
                rec.local_path = str(file_path)
            if rec.local_path and not self.args.dry_run:
                self._write_unique_file(Path(rec.local_path), raw)
            self._add_record(rec)

    def discover(
        self, start_urls: List[str], out_dir: Path
    ) -> Tuple[Dict[str, str], Set[str]]:
        """Başlangıç URL'lerinden (ve istenirse crawl ile) JS URL'lerini toplar."""
        root_hosts = {
            (urllib.parse.urlparse(u).hostname or "").lower()
            for u in start_urls
            if urllib.parse.urlparse(u).hostname
        }
        visited_pages: Set[str] = set()
        queue: List[str] = list(dict.fromkeys(start_urls))
        js_sources: Dict[str, str] = {}  # js_url -> first source_page

        start_set = set(start_urls)
        while queue:
            page_url = queue.pop(0)
            if page_url in visited_pages:
                continue
            if self.args.crawl and page_url not in start_set and len(visited_pages) >= self.args.max_pages:
                continue
            visited_pages.add(page_url)

            print(f"[*] Sayfa taranıyor: {page_url}")
            status, headers, body, err = self.client.fetch(page_url)
            if err or status is None or status >= 400:
                print(f"[!] Sayfa alınamadı ({page_url}): {err or f'HTTP {status}'}")
                continue

            content_type = headers.get("content-type", "")
            text = decode_text(body, content_type)
            parser = PageParser()
            parser.feed(text)

            for raw_src in parser.script_urls:
                js_url = normalize_url(page_url, raw_src)
                if not js_url:
                    continue
                if self.args.same_origin and not is_same_site(js_url, root_hosts):
                    continue
                if self._is_excluded(js_url):
                    continue
                js_sources.setdefault(js_url, page_url)

            if self.args.deep:
                for js_url in extract_embedded_js_urls(text, page_url):
                    if self.args.same_origin and not is_same_site(js_url, root_hosts):
                        continue
                    if self._is_excluded(js_url):
                        continue
                    js_sources.setdefault(js_url, page_url)

            if self.args.save_inline and parser.inline_scripts:
                self._save_inline_scripts(page_url, parser.inline_scripts, out_dir, root_hosts)

            if self.args.crawl:
                for raw_link in parser.page_links:
                    link_url = normalize_url(page_url, raw_link)
                    if not link_url:
                        continue
                    if not is_same_site(link_url, root_hosts):
                        continue
                    if looks_like_js_url(link_url):
                        if not self._is_excluded(link_url):
                            js_sources.setdefault(link_url, page_url)
                        continue
                    # İkili dosyaları gereksiz yere crawl etme
                    path_lower = urllib.parse.urlparse(link_url).path.lower()
                    if path_lower.endswith(
                        (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".ico", ".woff", ".woff2", ".pdf", ".zip", ".mp4", ".mp3")
                    ):
                        continue
                    if link_url not in visited_pages and link_url not in queue:
                        queue.append(link_url)

        return js_sources, root_hosts

    def download_asset(
        self,
        url: str,
        source_page: str,
        out_dir: Path,
        root_hosts: Set[str],
        asset_type: str = "script",
    ) -> Tuple[AssetRecord, Optional[str], Optional[str]]:
        """Tek bir JS veya sourcemap dosyasını indirir."""
        rec = AssetRecord(
            url=url,
            asset_type=asset_type,
            source_page=source_page,
            third_party=not is_same_site(url, root_hosts),
        )
        status, headers, body, err = self.client.fetch(url)
        rec.status_code = status
        rec.content_type = headers.get("content-type", "")

        if err:
            rec.error = err
            self._add_record(rec)
            return rec, None, None

        if status is not None and status >= 400:
            rec.error = f"HTTP {status}"
            self._add_record(rec)
            return rec, None, None

        rec.size_bytes = len(body)
        digest = hashlib.sha256(body).hexdigest()
        rec.sha256 = digest

        default_ext = ".map" if asset_type == "sourcemap" else ".js"
        local_path = url_to_local_path(out_dir, url, default_ext=default_ext)

        if self.args.dedupe:
            with self.hash_lock:
                existing = self.hash_index.get(digest)
                if existing:
                    rec.duplicate_of = existing
                else:
                    self.hash_index[digest] = str(local_path)
                    rec.local_path = str(local_path)
        else:
            rec.local_path = str(local_path)

        if rec.local_path:
            self._write_unique_file(Path(rec.local_path), body)

        decoded_text: Optional[str] = None
        sourcemap_url: Optional[str] = None
        if asset_type == "script":
            decoded_text = decode_text(body, rec.content_type or "")
            sourcemap_url = extract_sourcemap_url(decoded_text, url, headers)
            rec.sourcemap_url = sourcemap_url

        self._add_record(rec)
        return rec, decoded_text, sourcemap_url

    def run(self, start_urls: List[str], out_dir: Path) -> int:
        out_dir.mkdir(parents=True, exist_ok=True)
        js_sources, root_hosts = self.discover(start_urls, out_dir)

        print(f"[+] Toplam {len(js_sources)} benzersiz JS URL'si keşfedildi.")

        if self.args.dry_run:
            for url in sorted(js_sources):
                tag = "[3P]" if not is_same_site(url, root_hosts) else "[1P]"
                print(f"  {tag} {url}")
            urls_file = out_dir / "urls.txt"
            urls_file.write_text("\n".join(sorted(js_sources)) + ("\n" if js_sources else ""), encoding="utf-8")
            print(f"[+] Liste kaydedildi: {urls_file}")
            return 0

        downloaded_urls: Set[str] = set()
        pending: Dict[str, str] = dict(js_sources)
        pending_sourcemaps: Dict[str, str] = {}
        deep_round = 0
        max_deep_rounds = 1 if self.args.deep else 0

        while pending:
            batch = list(pending.items())
            pending.clear()
            next_discovered: Dict[str, str] = {}

            with concurrent.futures.ThreadPoolExecutor(max_workers=self.args.threads) as pool:
                future_map = {
                    pool.submit(self.download_asset, url, src, out_dir, root_hosts, "script"): url
                    for url, src in batch
                    if url not in downloaded_urls
                }
                for fut in concurrent.futures.as_completed(future_map):
                    url = future_map[fut]
                    downloaded_urls.add(url)
                    rec, text, sm_url = fut.result()
                    if rec.error:
                        print(f"  [!] HATA {url} -> {rec.error}")
                    elif rec.duplicate_of:
                        print(f"  [=] KOPYA {url} -> {rec.duplicate_of}")
                    else:
                        tag = "[3P]" if rec.third_party else "[1P]"
                        print(f"  [+] {tag} ({rec.size_bytes} B) {url}")
                    if sm_url and self.args.sourcemaps:
                        pending_sourcemaps.setdefault(sm_url, url)
                    if text and self.args.deep and deep_round < max_deep_rounds:
                        for found_url in extract_embedded_js_urls(text, url):
                            if found_url in downloaded_urls or found_url in next_discovered:
                                continue
                            if self.args.same_origin and not is_same_site(found_url, root_hosts):
                                continue
                            if self._is_excluded(found_url):
                                continue
                            next_discovered[found_url] = url

            if next_discovered and deep_round < max_deep_rounds:
                deep_round += 1
                print(f"[*] Derin tarama ile {len(next_discovered)} ek JS URL'si bulundu, indiriliyor...")
                pending.update(next_discovered)

        if self.args.sourcemaps and pending_sourcemaps:
            print(f"[*] {len(pending_sourcemaps)} source map (.js.map) indiriliyor...")
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.args.threads) as pool:
                future_map = {
                    pool.submit(self.download_asset, sm_url, src, out_dir, root_hosts, "sourcemap"): sm_url
                    for sm_url, src in pending_sourcemaps.items()
                }
                for fut in concurrent.futures.as_completed(future_map):
                    sm_url = future_map[fut]
                    rec, _, _ = fut.result()
                    if rec.error:
                        print(f"  [!] MAP HATA {sm_url} -> {rec.error}")
                    else:
                        print(f"  [+] MAP ({rec.size_bytes} B) {sm_url}")

        # Çıktı raporlarını yaz
        all_js_urls = sorted({r.url for r in self.records if r.asset_type == "script"})
        (out_dir / "urls.txt").write_text(
            "\n".join(all_js_urls) + ("\n" if all_js_urls else ""),
            encoding="utf-8",
        )

        saved_count = sum(1 for r in self.records if r.local_path and not r.error)
        error_count = sum(1 for r in self.records if r.error)
        dup_count = sum(1 for r in self.records if r.duplicate_of)
        map_count = sum(1 for r in self.records if r.asset_type == "sourcemap" and r.local_path and not r.error)
        total_bytes = sum(r.size_bytes for r in self.records if r.local_path and not r.error)

        manifest = {
            "version": VERSION,
            "targets": start_urls,
            "summary": {
                "total_records": len(self.records),
                "saved_files": saved_count,
                "duplicates_skipped": dup_count,
                "sourcemaps_saved": map_count,
                "errors": error_count,
                "total_bytes": total_bytes,
            },
            "assets": [asdict(r) for r in self.records],
        }
        manifest_path = out_dir / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")

        print("\n--- ÖZET ---")
        print(f"Kaydedilen dosya : {saved_count}")
        print(f"Source map       : {map_count}")
        print(f"Kopya (atlanan)  : {dup_count}")
        print(f"Hata             : {error_count}")
        print(f"Toplam boyut     : {total_bytes / 1024:.1f} KB")
        print(f"Çıktı klasörü    : {out_dir.resolve()}")
        print(f"Rapor            : {manifest_path.resolve()}")
        return 0


def normalize_target(raw: str) -> str:
    raw = raw.strip()
    if not raw.startswith(("http://", "https://")):
        return f"https://{raw}"
    return raw


def load_targets(args: argparse.Namespace) -> List[str]:
    targets: List[str] = []
    if args.url:
        targets.extend(normalize_target(u) for u in args.url if u.strip())
    if args.file:
        path = Path(args.file)
        if not path.is_file():
            raise FileNotFoundError(f"Hedef dosyası bulunamadı: {path}")
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                targets.append(normalize_target(line))
    return list(dict.fromkeys(targets))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="jsgrab",
        description=(
            "Bir web sitesinin JavaScript (.js/.mjs/.cjs) dosyalarını toplu olarak "
            "keşfeden ve indiren araç. Yalnızca yetkili olduğunuz hedeflerde kullanınız."
        ),
    )
    target_group = parser.add_argument_group("Hedef")
    target_group.add_argument("-u", "--url", action="append", help="Hedef URL (birden fazla kez kullanılabilir)")
    target_group.add_argument("-f", "--file", help="Her satırda bir URL içeren dosya yolu")

    out_group = parser.add_argument_group("Çıktı")
    out_group.add_argument("-o", "--output", help="Çıktı klasörü (varsayılan: ./js_dump/<domain>)")
    out_group.add_argument("--dry-run", action="store_true", help="İndirme yapmadan yalnızca JS URL'lerini listele")
    out_group.add_argument("--save-inline", action="store_true", help="Satır içi <script> bloklarını da kaydet")
    out_group.add_argument("--sourcemaps", action="store_true", help="Bulunan .js.map dosyalarını da indir")
    out_group.add_argument("--dedupe", action="store_true", help="Aynı SHA-256 içeriğe sahip kopya dosyaları tekrar kaydetme")

    scope_group = parser.add_argument_group("Keşif ve Kapsam")
    scope_group.add_argument("--same-origin", action="store_true", help="Yalnızca hedef domain ve alt alan adlarındaki JS'leri al")
    scope_group.add_argument("--deep", action="store_true", help="HTML ve JS içinde referans verilen ek chunk/JS URL'lerini de çıkar")
    scope_group.add_argument("--crawl", action="store_true", help="Aynı sitedeki bağlantılı sayfaları da tarayıp JS topla")
    scope_group.add_argument("--max-pages", type=int, default=15, help="--crawl ile taranacak maksimum sayfa sayısı (varsayılan: 15)")
    scope_group.add_argument("--exclude", help="Hariç tutulacak URL regex deseni")

    net_group = parser.add_argument_group("Ağ ve Performans")
    net_group.add_argument("-t", "--threads", type=int, default=10, help="Eşzamanlı indirme sayısı (varsayılan: 10)")
    net_group.add_argument("--timeout", type=int, default=15, help="İstek zaman aşımı saniye (varsayılan: 15)")
    net_group.add_argument("--delay", type=float, default=0.0, help="İstekler arası minimum bekleme saniye (varsayılan: 0)")
    net_group.add_argument("--max-size-mb", type=int, default=20, help="Dosya başı maksimum boyut MB (varsayılan: 20)")
    net_group.add_argument("--retries", type=int, default=1, help="Geçici ağ ve HTTP hataları için yeniden deneme sayısı (varsayılan: 1)")
    net_group.add_argument("-H", "--header", action="append", default=[], help='Ek HTTP header ("Anahtar: Değer")')
    net_group.add_argument("--cookie", help='Cookie header değeri ("sid=abc; ...")')
    net_group.add_argument("--user-agent", default=DEFAULT_USER_AGENT, help="Özel User-Agent")
    net_group.add_argument("--proxy", help="HTTP/HTTPS proxy (örn: http://127.0.0.1:8080)")
    net_group.add_argument("-k", "--insecure", action="store_true", help="TLS sertifika doğrulamasını devre dışı bırak")
    parser.add_argument("--version", action="version", version=f"jsgrab {VERSION}")
    return parser


def main(argv: Optional[Iterable[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        targets = load_targets(args)
    except Exception as exc:
        print(f"[!] Hata: {exc}", file=sys.stderr)
        return 1

    if not targets:
        parser.print_help()
        print("\n[!] En az bir hedef (-u veya -f) belirtmelisiniz.", file=sys.stderr)
        return 1

    if args.output:
        out_dir = Path(args.output)
    else:
        first_host = urllib.parse.urlparse(targets[0]).netloc or "target"
        out_dir = Path("js_dump") / sanitize_segment(first_host.replace(":", "_"))

    try:
        grabber = JSGrabber(args)
        return grabber.run(targets, out_dir)
    except KeyboardInterrupt:
        print("\n[!] İşlem kullanıcı tarafından durduruldu.", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"[!] Beklenmeyen hata: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
