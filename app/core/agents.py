"""User-agent catalog and per-page sampling."""

import random

DEFAULT_AGENTS: list[dict[str, str]] = [
    {"id": "win-chrome", "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "device_type": "desktop", "browser": "Chrome"},
    {"id": "win-edge", "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0", "device_type": "desktop", "browser": "Edge"},
    {"id": "win-firefox", "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0", "device_type": "desktop", "browser": "Firefox"},
    {"id": "win-opera", "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 OPR/116.0.0.0", "device_type": "desktop", "browser": "Opera"},
    {"id": "win-chrome-32", "user_agent": "Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "device_type": "desktop", "browser": "Chrome"},
    {"id": "mac-safari", "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15", "device_type": "desktop", "browser": "Safari"},
    {"id": "mac-chrome", "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "device_type": "desktop", "browser": "Chrome"},
    {"id": "mac-firefox", "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.7; rv:133.0) Gecko/20100101 Firefox/133.0", "device_type": "desktop", "browser": "Firefox"},
    {"id": "mac-edge", "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0", "device_type": "desktop", "browser": "Edge"},
    {"id": "linux-chrome", "user_agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "device_type": "desktop", "browser": "Chrome"},
    {"id": "linux-firefox", "user_agent": "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0", "device_type": "desktop", "browser": "Firefox"},
    {"id": "linux-edge", "user_agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0", "device_type": "desktop", "browser": "Edge"},
    {"id": "android-chrome", "user_agent": "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36", "device_type": "mobile", "browser": "Chrome"},
    {"id": "android-firefox", "user_agent": "Mozilla/5.0 (Android 14; Mobile; rv:133.0) Gecko/133.0 Firefox/133.0", "device_type": "mobile", "browser": "Firefox"},
    {"id": "android-samsung", "user_agent": "Mozilla/5.0 (Linux; Android 14; SM-S921B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/26.0 Chrome/125.0.0.0 Mobile Safari/537.36", "device_type": "mobile", "browser": "Samsung Internet"},
    {"id": "android-edge", "user_agent": "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36 EdgA/131.0.0.0", "device_type": "mobile", "browser": "Edge"},
    {"id": "iphone-safari", "user_agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1", "device_type": "mobile", "browser": "Safari"},
    {"id": "iphone-chrome", "user_agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.0.0 Mobile/15E148 Safari/604.1", "device_type": "mobile", "browser": "Chrome"},
    {"id": "ipad-safari", "user_agent": "Mozilla/5.0 (iPad; CPU OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1", "device_type": "tablet", "browser": "Safari"},
    {"id": "android-tablet", "user_agent": "Mozilla/5.0 (Linux; Android 14; Pixel Tablet) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "device_type": "tablet", "browser": "Chrome"},
]


def select_agents(count: int) -> list[dict[str, str]]:
    return random.sample(DEFAULT_AGENTS, min(max(count, 0), len(DEFAULT_AGENTS)))
