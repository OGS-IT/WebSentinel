"""Multi-language Playwright headless crawler and deterministic DOM normalizer."""

import asyncio
import hashlib
import logging
import random
import re
import xml.etree.ElementTree as ET
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import httpx
from bs4 import BeautifulSoup, Comment
from playwright.async_api import Browser, async_playwright

from app.core.agents import select_agents
from app.core.config import get_settings
from app.core.locales import (
    DEFAULT_RANDOM_LANGUAGES_COUNT,
    DEFAULT_STATIC_LANGUAGE,
    SUPPORTED_LOCALE_CODES,
    is_supported_locale,
)
from app.core.referers import select_referers

logger = logging.getLogger(__name__)

DEFAULT_USER_AGENT = "Mozilla/5.0 (compatible; OGS-Web-Integrity-Sentinel/2.1; +https://www.ogs.it)"

IGNORED_EXTENSIONS = {
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".rar",
    ".7z",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".svg",
    ".ico",
    ".mp3",
    ".mp4",
    ".avi",
    ".mov",
    ".wmv",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".csv",
    ".xml",
    ".json",
    ".css",
    ".js",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
}

VOLATILE_QUERY_PARAMS = {
    "_",
    "_t",
    "t",
    "ts",
    "timestamp",
    "nocache",
    "cachebust",
    "cb",
    "rnd",
    "rand",
    "v",
    "ver",
    "sid",
    "sessionid",
    "phpsessid",
    "jsessionid",
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
}

CSRF_TOKEN_PATTERNS = re.compile(
    r"(csrf|xsrf|nonce|requestverificationtoken|form_build_id|form_token|authenticity_token|viewstate|eventvalidation)",
    re.IGNORECASE,
)

# Matches ISO timestamps and long hex nonces >= 32 chars
VOLATILE_TEXT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"),
        "[TIMESTAMP]",
    ),
    (
        re.compile(r"\b[0-9a-fA-F]{32,64}\b"),
        "[HEX_TOKEN]",
    ),
]


@dataclass
class CrawledPageArtifact:
    """Artifacts saved on disk for one page, language, agent, and referer capture."""

    page_url: str
    language: str
    http_status: int | None
    raw_html_path: str
    normalized_text_path: str
    screenshot_path: str
    normalized_text: str
    external_links: list[str]
    error: str | None = None
    simulated_agent: str = DEFAULT_USER_AGENT
    simulated_referer: str = ""


def select_scan_languages(
    static_language: str = DEFAULT_STATIC_LANGUAGE,
    random_languages_count: int = DEFAULT_RANDOM_LANGUAGES_COUNT,
) -> list[str]:
    """Return [static_language] followed by N distinct randomly sampled locales from the full catalog."""
    normalized_static = (static_language or "").strip()
    if not is_supported_locale(normalized_static):
        normalized_static = DEFAULT_STATIC_LANGUAGE

    candidate_pool = [code for code in SUPPORTED_LOCALE_CODES if code != normalized_static]
    try:
        requested_count = int(random_languages_count)
    except (TypeError, ValueError):
        requested_count = DEFAULT_RANDOM_LANGUAGES_COUNT

    sample_size = min(max(0, requested_count), len(candidate_pool))
    extra_random = random.sample(candidate_pool, sample_size) if sample_size > 0 else []
    return [normalized_static, *extra_random]


def select_combination_for_page(
    static_language: str,
    random_languages_count: int,
    simulated_agents_count: int,
    simulated_referers_count: int,
) -> tuple[list[str], list[dict[str, str]], list[dict[str, str]]]:
    """Select one locale, agent, and referer set shared by all captures of a page."""
    return (
        select_scan_languages(static_language, random_languages_count),
        select_agents(simulated_agents_count),
        select_referers(simulated_referers_count),
    )


def normalize_url(raw_url: str) -> str:
    """Normalize URL by removing fragments, sorting non-volatile query params, and trimming slash."""
    parsed = urlparse(raw_url.strip())
    scheme = parsed.scheme.lower() or "https"
    netloc = parsed.netloc.lower()
    path = parsed.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")

    filtered_params = [
        (k, v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=True)
        if k.lower() not in VOLATILE_QUERY_PARAMS
    ]
    filtered_params.sort()
    query = urlencode(filtered_params)
    return urlunparse((scheme, netloc, path, "", query, ""))


def is_valid_internal_url(candidate_url: str, root_host: str) -> bool:
    """Return True if candidate_url is an HTTP(S) HTML-like page on the same host."""
    parsed = urlparse(candidate_url)
    if parsed.scheme not in {"http", "https"}:
        return False
    if parsed.netloc.lower() != root_host.lower():
        return False
    lower_path = parsed.path.lower()
    for ext in IGNORED_EXTENSIONS:
        if lower_path.endswith(ext):
            return False
    return True


def normalize_fixed_pages(root_url: str, raw_pages: list[str] | None) -> list[str]:
    """Normalize and deduplicate fixed pages belonging to the site's host."""
    return _normalize_site_pages(root_url, raw_pages, "Pagina fissa")


def normalize_never_monitor_pages(root_url: str, raw_pages: list[str] | None) -> list[str]:
    """Normalize and deduplicate pages excluded from random monitoring."""
    return _normalize_site_pages(root_url, raw_pages, "Pagina da non monitorare")


def _normalize_site_pages(
    root_url: str, raw_pages: list[str] | None, label: str
) -> list[str]:
    normalized_root = normalize_url(root_url)
    root_host = urlparse(normalized_root).netloc.lower()
    pages: list[str] = []
    seen: set[str] = set()
    for raw_page in raw_pages or []:
        item = raw_page.strip()
        if not item:
            continue
        url = urljoin(f"{normalized_root.rstrip('/')}/", item)
        normalized = normalize_url(url)
        if not is_valid_internal_url(normalized, root_host):
            raise ValueError(f"{label} non valida o esterna al sito: {item}")
        if normalized not in seen:
            seen.add(normalized)
            pages.append(normalized)
    return pages


def normalize_html_content(raw_html: str, page_url: str) -> tuple[str, list[str]]:
    """Extract deterministic visible text and sorted [EXTERNAL_LINKS] from rendered HTML."""
    try:
        soup = BeautifulSoup(raw_html, "lxml")
    except Exception:
        soup = BeautifulSoup(raw_html, "html.parser")

    page_host = urlparse(page_url).netloc.lower()
    external_urls: set[str] = set()

    # Collect external URLs across tags BEFORE stripping non-visible tags (like <script src>)
    attr_map = {
        "a": "href",
        "script": "src",
        "img": "src",
        "iframe": "src",
        "link": "href",
        "form": "action",
        "embed": "src",
        "object": "data",
    }
    for tag_name, attr_name in attr_map.items():
        for tag in soup.find_all(tag_name):
            raw_ref = tag.get(attr_name)
            if not raw_ref or not isinstance(raw_ref, str):
                continue
            ref = raw_ref.strip()
            if not ref or ref.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
                continue
            absolute_ref = urljoin(page_url, ref)
            parsed_ref = urlparse(absolute_ref)
            if parsed_ref.scheme in {"http", "https"} and parsed_ref.netloc:
                ref_host = parsed_ref.netloc.lower()
                if ref_host != page_host:
                    clean_ext = urlunparse(
                        (parsed_ref.scheme.lower(), ref_host, parsed_ref.path or "/", "", "", "")
                    )
                    external_urls.add(clean_ext)

    # Remove HTML comments
    for comment in soup.find_all(string=lambda text: isinstance(text, Comment)):
        comment.extract()

    # Remove non-content elements
    for tag in soup(["script", "style", "noscript", "template", "svg", "meta", "link"]):
        tag.decompose()

    # Remove hidden inputs and elements matching CSRF/nonce identifiers
    for hidden_input in soup.find_all("input", attrs={"type": re.compile(r"^hidden$", re.I)}):
        hidden_input.decompose()

    for tag in list(soup.find_all(True)):
        if tag.attrs is None:
            continue
        tag_id = str(tag.get("id", ""))
        tag_name_attr = str(tag.get("name", ""))
        if CSRF_TOKEN_PATTERNS.search(tag_id) or CSRF_TOKEN_PATTERNS.search(tag_name_attr):
            tag.decompose()

    # Extract clean visible text line by line
    raw_text = soup.get_text(separator="\n")
    cleaned_lines: list[str] = []
    for line in raw_text.splitlines():
        compact = " ".join(line.split()).strip()
        if not compact:
            continue
        for pattern, replacement in VOLATILE_TEXT_PATTERNS:
            compact = pattern.sub(replacement, compact)
        cleaned_lines.append(compact)

    sorted_external = sorted(external_urls)
    output_parts = ["\n".join(cleaned_lines), "", "[EXTERNAL_LINKS]"]
    if sorted_external:
        output_parts.extend(sorted_external)
    else:
        output_parts.append("(none)")

    return "\n".join(output_parts) + "\n", sorted_external


async def fetch_sitemap_urls(root_url: str, max_urls: int = 50) -> list[str]:
    """Fetch and parse /sitemap.xml (including sitemapindex) for internal URLs."""
    parsed_root = urlparse(root_url)
    root_host = parsed_root.netloc.lower()
    sitemap_url = f"{parsed_root.scheme}://{parsed_root.netloc}/sitemap.xml"
    discovered: list[str] = []

    async def _parse_xml_url(client: httpx.AsyncClient, url: str, depth: int = 0) -> None:
        if depth > 1 or len(discovered) >= max_urls:
            return
        try:
            resp = await client.get(url, timeout=10.0, follow_redirects=True)
            if resp.status_code != 200 or not resp.text.strip().startswith("<"):
                return
            root_elem = ET.fromstring(resp.text)
            tag_lower = root_elem.tag.lower()
            if tag_lower.endswith("sitemapindex"):
                for loc in root_elem.findall(".//{*}loc"):
                    if loc.text:
                        await _parse_xml_url(client, loc.text.strip(), depth + 1)
                        if len(discovered) >= max_urls:
                            break
            else:
                for loc in root_elem.findall(".//{*}loc"):
                    if loc.text:
                        candidate = normalize_url(loc.text.strip())
                        if is_valid_internal_url(candidate, root_host) and candidate not in discovered:
                            discovered.append(candidate)
                            if len(discovered) >= max_urls:
                                break
        except Exception as exc:
            logger.debug("Sitemap fetch/parse skipped for %s: %s", url, exc)

    async with httpx.AsyncClient(
        headers={"User-Agent": "OGS-Web-Integrity-Sentinel/2.1"}
    ) as client:
        await _parse_xml_url(client, sitemap_url)

    return discovered


async def discover_site_pages(
    browser: Browser,
    root_url: str,
    max_pages: int,
    crawl_depth: int,
    reference_language: str = DEFAULT_STATIC_LANGUAGE,
    should_stop: Callable[[], bool] | None = None,
    fixed_pages: list[str] | None = None,
    never_monitor_pages: list[str] | None = None,
) -> list[str]:
    """Return fixed pages followed by a random sample of discovered internal pages."""
    normalized_root = normalize_url(root_url)
    root_host = urlparse(normalized_root).netloc.lower()
    normalized_fixed = normalize_fixed_pages(root_url, fixed_pages)
    fixed_set = set(normalized_fixed)
    never_monitor_set = set(normalize_never_monitor_pages(root_url, never_monitor_pages))
    if max_pages <= 0:
        return normalized_fixed

    candidate_limit = max(max_pages * 5, max_pages + len(fixed_set) + 25)
    ref_lang = (
        reference_language.strip()
        if is_supported_locale((reference_language or "").strip())
        else DEFAULT_STATIC_LANGUAGE
    )

    visited: set[str] = set()
    ordered_pages: list[str] = []
    queue: deque[tuple[str, int]] = deque([(normalized_root, 0)])

    sitemap_candidates = await fetch_sitemap_urls(normalized_root, max_urls=candidate_limit)
    for sm_url in sitemap_candidates:
        if sm_url != normalized_root and crawl_depth >= 1:
            queue.append((sm_url, 1))

    context = await browser.new_context(
        locale=ref_lang,
        extra_http_headers={"Accept-Language": f"{ref_lang},en;q=0.8"},
        viewport={"width": 1440, "height": 900},
        user_agent="Mozilla/5.0 (compatible; OGS-Web-Integrity-Sentinel/2.1; +https://www.ogs.it)",
    )
    page = await context.new_page()

    try:
        while queue and len(ordered_pages) < candidate_limit:
            if should_stop is not None and should_stop():
                break
            current_url, depth = queue.popleft()
            if current_url in visited:
                continue
            visited.add(current_url)
            ordered_pages.append(current_url)

            if depth >= crawl_depth or len(ordered_pages) >= candidate_limit:
                continue

            try:
                try:
                    await page.goto(current_url, wait_until="networkidle", timeout=20000)
                except Exception:
                    await page.wait_for_timeout(1200)

                links_data: list[dict[str, object]] = await page.evaluate(
                    """() => {
                        const anchors = Array.from(document.querySelectorAll('a[href]'));
                        return anchors.map(a => ({
                            href: a.href,
                            isNav: Boolean(a.closest('nav, header, [role="navigation"], .menu, .navbar'))
                        }));
                    }"""
                )

                nav_links: list[str] = []
                body_links: list[str] = []
                for item in links_data:
                    href = str(item.get("href") or "").strip()
                    if not href:
                        continue
                    norm_href = normalize_url(href)
                    if not is_valid_internal_url(norm_href, root_host):
                        continue
                    if norm_href in visited:
                        continue
                    if item.get("isNav"):
                        if norm_href not in nav_links:
                            nav_links.append(norm_href)
                    else:
                        if norm_href not in body_links:
                            body_links.append(norm_href)

                for next_url in [*nav_links, *body_links]:
                    if next_url not in visited:
                        queue.append((next_url, depth + 1))
            except Exception as exc:
                logger.warning("Link discovery error on %s: %s", current_url, exc)
    finally:
        await page.close()
        await context.close()

    random_pool = [
        url
        for url in ordered_pages
        if url not in fixed_set and url not in never_monitor_set
    ]
    sample_count = min(max_pages, len(random_pool))
    sampled_random = random.sample(random_pool, sample_count) if sample_count else []
    return [*normalized_fixed, *sampled_random]


async def capture_page_for_language(
    browser: Browser,
    site_id: int,
    scan_id: int,
    page_url: str,
    language: str,
    artifacts_root: Path | None = None,
    simulated_agent: str | None = None,
    simulated_referer: str | None = None,
) -> CrawledPageArtifact:
    """Render a single page with explicit locale & Accept-Language and save HTML, text, and PNG."""
    settings = get_settings()
    base_dir = (artifacts_root or settings.artifacts_base_path).resolve()

    url_hash = hashlib.sha256(page_url.encode("utf-8")).hexdigest()[:16]
    agent = simulated_agent or DEFAULT_USER_AGENT
    referer = simulated_referer or ""
    variant_hash = hashlib.sha256(f"{agent}\0{referer}".encode("utf-8")).hexdigest()[:16]
    artifact_dir = base_dir / f"site_{site_id}" / f"scan_{scan_id}" / f"{url_hash}_{language}_{variant_hash}"
    artifact_dir.mkdir(parents=True, exist_ok=True)

    raw_html_file = artifact_dir / "raw.html"
    normalized_text_file = artifact_dir / "normalized.txt"
    screenshot_file = artifact_dir / "screenshot.png"

    extra_headers = {"Accept-Language": f"{language},en;q=0.7"}
    if referer:
        extra_headers["Referer"] = referer
    context = await browser.new_context(
        locale=language,
        extra_http_headers=extra_headers,
        viewport={"width": 1440, "height": 900},
        user_agent=agent,
    )
    page = await context.new_page()

    http_status: int | None = None
    error_msg: str | None = None

    try:
        response = None
        try:
            response = await page.goto(page_url, wait_until="networkidle", timeout=25000)
        except Exception as nav_exc:
            logger.info(
                "networkidle timeout/fallback for %s [%s]: %s", page_url, language, nav_exc
            )
            await page.wait_for_timeout(1500)

        if response is not None:
            http_status = response.status

        raw_html = await page.content()
        normalized_text, external_links = normalize_html_content(raw_html, page_url)

        raw_html_file.write_text(raw_html, encoding="utf-8")
        normalized_text_file.write_text(normalized_text, encoding="utf-8")
        await page.screenshot(path=str(screenshot_file), full_page=True)

    except Exception as exc:
        error_msg = str(exc)
        logger.error("Failed capturing %s [%s]: %s", page_url, language, exc)
        fallback_html = f"<html><body><!-- Capture error: {exc} --></body></html>"
        normalized_text, external_links = normalize_html_content(fallback_html, page_url)
        raw_html_file.write_text(fallback_html, encoding="utf-8")
        normalized_text_file.write_text(normalized_text, encoding="utf-8")
        if not screenshot_file.exists():
            from PIL import Image

            Image.new("RGB", (64, 64), color=(240, 240, 240)).save(screenshot_file, format="PNG")
    finally:
        await page.close()
        await context.close()

    return CrawledPageArtifact(
        page_url=page_url,
        language=language,
        http_status=http_status,
        raw_html_path=raw_html_file.as_posix(),
        normalized_text_path=normalized_text_file.as_posix(),
        screenshot_path=screenshot_file.as_posix(),
        normalized_text=normalized_text,
        external_links=external_links,
        error=error_msg,
        simulated_agent=agent,
        simulated_referer=referer,
    )


async def crawl_site(
    site_id: int,
    scan_id: int,
    root_url: str,
    max_pages: int,
    crawl_depth: int,
    static_language: str,
    random_languages_count: int,
    simulated_agents_count: int,
    simulated_referers_count: int,
    should_stop: Callable[[], bool] | None = None,
    fixed_pages: list[str] | None = None,
    never_monitor_pages: list[str] | None = None,
) -> list[CrawledPageArtifact]:
    """Discover pages and independently select the shared simulation set for each page."""
    results: list[CrawledPageArtifact] = []
    ref_lang = select_scan_languages(static_language, 0)[0]
    captured_combinations = 0

    async with async_playwright() as p:
        browser = await p.chromium.launch(
            headless=True,
            args=["--no-sandbox", "--disable-dev-shm-usage"],
        )
        try:
            discovered_pages = await discover_site_pages(
                browser=browser,
                root_url=root_url,
                max_pages=max_pages,
                crawl_depth=crawl_depth,
                reference_language=ref_lang,
                should_stop=should_stop,
                fixed_pages=fixed_pages,
                never_monitor_pages=never_monitor_pages,
            )

            for page_index, page_url in enumerate(discovered_pages, start=1):
                if should_stop is not None and should_stop():
                    break
                page_languages, agents, referers = select_combination_for_page(
                    static_language=static_language,
                    random_languages_count=random_languages_count,
                    simulated_agents_count=simulated_agents_count,
                    simulated_referers_count=simulated_referers_count,
                )
                agent_values = [item["user_agent"] for item in agents] or [DEFAULT_USER_AGENT]
                referer_values = [item["referer"] for item in referers] or [""]
                page_combinations = len(page_languages) * len(agent_values) * len(referer_values)
                logger.info(
                    "Scansione %s pagina %s: %s combinazioni pagina/lingua/agent/referer.",
                    scan_id,
                    page_index,
                    page_combinations,
                )
                for lang in page_languages:
                    for agent in agent_values:
                        for referer in referer_values:
                            if should_stop is not None and should_stop():
                                break
                            artifact = await capture_page_for_language(
                                browser=browser,
                                site_id=site_id,
                                scan_id=scan_id,
                                page_url=page_url,
                                language=lang,
                                simulated_agent=agent,
                                simulated_referer=referer,
                            )
                            results.append(artifact)
                            captured_combinations += 1
                            await asyncio.sleep(0.1)
                        if should_stop is not None and should_stop():
                            break
                    if should_stop is not None and should_stop():
                        break
                if should_stop is not None and should_stop():
                    break
        finally:
            await browser.close()

    logger.info(
        "Scansione %s: %s combinazioni di cattura completate.",
        scan_id,
        captured_combinations,
    )
    return results