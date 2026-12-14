"""Referer catalog and per-page sampling."""

import random

REFERERS: list[dict[str, str]] = [
    {"id": "direct", "referer": "", "source": "Diretto"},
    {"id": "google", "referer": "https://www.google.com/", "source": "Google"},
    {"id": "bing", "referer": "https://www.bing.com/", "source": "Bing"},
    {"id": "mozilla", "referer": "https://www.mozilla.org/", "source": "Mozilla"},
    {"id": "duckduckgo", "referer": "https://duckduckgo.com/", "source": "DuckDuckGo"},
    {"id": "facebook", "referer": "https://www.facebook.com/", "source": "Facebook"},
    {"id": "linkedin", "referer": "https://www.linkedin.com/", "source": "LinkedIn"},
    {"id": "gmail", "referer": "https://mail.google.com/", "source": "Gmail"},
    {"id": "outlook", "referer": "https://outlook.live.com/", "source": "Outlook"},
    {"id": "yahoo", "referer": "https://search.yahoo.com/", "source": "Yahoo"},
    {"id": "ecosia", "referer": "https://www.ecosia.org/", "source": "Ecosia"},
    {"id": "brave", "referer": "https://search.brave.com/", "source": "Brave"},
    {"id": "qwant", "referer": "https://www.qwant.com/", "source": "Qwant"},
    {"id": "wikipedia", "referer": "https://www.wikipedia.org/", "source": "Wikipedia"},
    {"id": "youtube", "referer": "https://www.youtube.com/", "source": "YouTube"},
    {"id": "reddit", "referer": "https://www.reddit.com/", "source": "Reddit"},
    {"id": "instagram", "referer": "https://www.instagram.com/", "source": "Instagram"},
    {"id": "mastodon", "referer": "https://mastodon.social/", "source": "Mastodon"},
    {"id": "proton", "referer": "https://mail.proton.me/", "source": "Proton Mail"},
    {"id": "telegram", "referer": "https://web.telegram.org/", "source": "Telegram"},
]


def select_referers(count: int) -> list[dict[str, str]]:
    return random.sample(REFERERS, min(max(count, 0), len(REFERERS)))
