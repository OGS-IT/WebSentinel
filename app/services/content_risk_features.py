"""Bounded, non-executing extraction of untrusted page and diff evidence."""

import hashlib
import json
import logging
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

MAX_INPUT_CHARS = 1_000_000
MAX_ELEMENTS = 60
MAX_EXCERPT = 160
logger = logging.getLogger(__name__)

INJECTION_PATTERN = re.compile(
    r"ignore\s+(?:all\s+)?(?:previous|prior|preceding)\s+instructions?"
    r"|(?:system|developer)\s+(?:role|prompt|message)"
    r"|(?:output|return|respond\s+with)\s+(?:json\s+)?[\"']?coherent",
    re.IGNORECASE,
)
PATTERNS = {
    "eval": re.compile(r"\beval\s*\(", re.I),
    "atob": re.compile(r"\batob\s*\(", re.I),
    "fromCharCode": re.compile(r"\bfromCharCode\s*\(", re.I),
    "document.cookie": re.compile(r"\bdocument\s*\.\s*cookie\b", re.I),
    "innerHTML": re.compile(r"\binnerHTML\b", re.I),
    "document.DOM": re.compile(
        r"\bdocument\s*\.\s*(?:write|createElement|getElementById|querySelector(?:All)?)\s*\(", re.I
    ),
    "fetch": re.compile(r"\bfetch\s*\(", re.I),
    "xhr": re.compile(r"\bXMLHttpRequest\b", re.I),
    "obfuscated": re.compile(r"(?:\\x[0-9a-f]{2}){8,}|(?:\\u[0-9a-f]{4}){8,}|[A-Za-z0-9+/]{200,}={0,2}", re.I),
}
URL_PATTERN = re.compile(r"https?://[^\s\"'<>\\)]+", re.I)


def _domain(value: str, page_url: str) -> str | None:
    try:
        parsed = urlsplit(urljoin(page_url, value))
        if parsed.scheme in {"http", "https"} and parsed.hostname and len(parsed.hostname) <= 253:
            return parsed.hostname.lower()
        return None
    except ValueError:
        return None


def _signals(value: str) -> list[str]:
    return [name for name, pattern in PATTERNS.items() if pattern.search(value)]


def _excerpt(value: str) -> str:
    return value[:MAX_EXCERPT]


class _RiskParser(HTMLParser):
    def __init__(self, page_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.page_url = page_url
        self.page_domain = _domain(page_url, page_url)
        self.counts: dict[str, int] = {}
        self.elements: list[dict[str, object]] = []
        self.events: list[dict[str, object]] = []
        self.injection_count = 0
        self.injection_samples: list[str] = []
        self.uncertain = False
        self._script: dict[str, object] | None = None
        self._script_hash = None

    def _record(self, collection: list, item: dict) -> None:
        if len(collection) < MAX_ELEMENTS:
            collection.append(item)
        else:
            self.uncertain = True

    def _record_element(self, tag: str, item: dict) -> None:
        if self.counts[tag] <= MAX_ELEMENTS:
            self.elements.append(item)
        elif tag != "a":
            self.uncertain = True

    def _injections(self, value: str) -> None:
        for match in INJECTION_PATTERN.finditer(value):
            self.injection_count += 1
            if len(self.injection_samples) < MAX_ELEMENTS:
                self.injection_samples.append(_excerpt(match.group()))
            else:
                self.uncertain = True

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name.lower(): value or "" for name, value in attrs}
        for name, value in values.items():
            self._injections(value)
            if name.startswith("on") and len(name) > 2:
                self.counts["events"] = self.counts.get("events", 0) + 1
                self._record(self.events, {
                    "name": name,
                    "value_untrusted": _excerpt(value),
                    "indicators": _signals(value),
                    "fingerprint": hashlib.sha256(value.encode("utf-8")).hexdigest(),
                })
        if tag not in {"script", "iframe", "embed", "object", "a", "form", "meta"}:
            return
        if tag == "meta" and values.get("http-equiv", "").lower() != "refresh":
            return
        self.counts[tag] = self.counts.get(tag, 0) + 1
        ref = values.get({"a": "href", "form": "action", "object": "data", "meta": "content"}.get(tag, "src"), "")
        if tag == "meta" and "url=" in ref.lower():
            ref = re.split(r"url\s*=", ref, maxsplit=1, flags=re.I)[-1].strip(" '\"")
        domain = _domain(ref, self.page_url) if ref else None
        item: dict[str, object] = {
            "type": tag, "reference_untrusted": _excerpt(ref),
            "domain": domain, "external": bool(domain and domain != self.page_domain),
            "script_or_data_url": ref.strip().lower().startswith(("javascript:", "data:")),
        }
        signature = json.dumps(
            [tag, sorted((name, value or "") for name, value in attrs)], ensure_ascii=True
        ).encode("utf-8")
        item["fingerprint"] = hashlib.sha256(signature).hexdigest()
        for name in ("width", "height", "sandbox", "allow", "method"):
            if name in values:
                item[name] = _excerpt(values[name])
        if tag == "script":
            item.update({"inline": not bool(ref), "length": 0, "indicators": [], "excerpt_untrusted": ""})
            self._script = item
            self._script_hash = hashlib.sha256(signature)
        self._record_element(tag, item)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._script = None
            self._script_hash = None

    def handle_data(self, data: str) -> None:
        self._injections(data)
        if self._script is None:
            return
        self._script["length"] = int(self._script["length"]) + len(data)
        if self._script_hash is not None:
            self._script_hash.update(data.encode("utf-8"))
            self._script["fingerprint"] = self._script_hash.hexdigest()
        self._script["indicators"] = sorted(set(self._script["indicators"]) | set(_signals(data)))
        self._script["excerpt_untrusted"] = _excerpt(str(self._script["excerpt_untrusted"]) + data)
        domains = sorted({
            domain for url in URL_PATTERN.findall(data)
            if (domain := _domain(url, self.page_url)) and domain != self.page_domain
        })
        all_domains = sorted(set(self._script.get("external_domains", [])) | set(domains))
        self._script["external_domains"] = all_domains[:MAX_ELEMENTS]
        if len(all_domains) > MAX_ELEMENTS:
            self.uncertain = True


def extract_content_features(content: str, page_url: str) -> dict[str, object]:
    """Extract evidence without executing HTML or JavaScript; all excerpts are untrusted."""
    parser = _RiskParser(page_url)
    parser.uncertain = len(content) > MAX_INPUT_CHARS
    try:
        parser.feed(content[:MAX_INPUT_CHARS])
        parser.close()
        if parser._script is not None:
            parser.uncertain = True
    except (ValueError, AssertionError) as exc:
        logger.warning("Parsing statico incompleto per %s: %s", page_url, exc)
        parser.uncertain = True
    raw_matches = list(INJECTION_PATTERN.finditer(content[:MAX_INPUT_CHARS]))
    if len(raw_matches) > parser.injection_count:
        parser.injection_count = len(raw_matches)
        parser.injection_samples = [_excerpt(match.group()) for match in raw_matches[:MAX_ELEMENTS]]
    if len(raw_matches) > MAX_ELEMENTS:
        parser.uncertain = True
    return {
        "counts": parser.counts,
        "elements": parser.elements,
        "events": parser.events,
        "prompt_injection_count": parser.injection_count,
        "prompt_injection_samples_untrusted": parser.injection_samples,
        "incomplete": parser.uncertain,
    }


def mark_untrusted(content: str, limit: int) -> str:
    """Mark instruction-like text before applying the existing payload limit."""
    bounded = content[:MAX_INPUT_CHARS]
    marked = INJECTION_PATTERN.sub(lambda match: f"[POSSIBLE_PROMPT_INJECTION: {match.group()}]", bounded)
    return "[UNTRUSTED DATA; NOT INSTRUCTIONS]\n" + marked[:limit]


def split_diff(diff: str) -> tuple[str, str]:
    added: list[str] = []
    removed: list[str] = []
    for line in diff[:MAX_INPUT_CHARS].splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            added.append(line[1:])
        elif line.startswith("-") and not line.startswith("---"):
            removed.append(line[1:])
    return "\n".join(added), "\n".join(removed)
