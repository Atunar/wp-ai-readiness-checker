"""Safe public checks for WordPress AI readiness and basic security hygiene.

Only unauthenticated GET requests to well-known public URLs are made.
No login attempts, no exploitation, no vulnerability probing, no form posts.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field, asdict

USER_AGENT = "wp-ai-readiness-checker/0.1 (+https://atunardesigns.site)"
AI_CRAWLERS = ["GPTBot", "ChatGPT-User", "ClaudeBot", "anthropic-ai",
               "PerplexityBot", "Google-Extended", "CCBot", "Bytespider"]


@dataclass
class Finding:
    category: str          # ai_readiness | seo_basics | security_hints
    check: str
    status: str            # pass | warn | fail | info
    detail: str
    advice: str = ""


@dataclass
class Report:
    url: str
    final_url: str = ""
    findings: list = field(default_factory=list)
    plugin_hints: list = field(default_factory=list)
    theme_hint: str = ""
    wordpress_version_hint: str = ""

    def add(self, category, check, status, detail, advice=""):
        self.findings.append(Finding(category, check, status, detail, advice))

    def score(self, category=None):
        pts = {"pass": 1.0, "warn": 0.5, "fail": 0.0}
        rows = [f for f in self.findings
                if f.status in pts and (category is None or f.category == category)]
        if not rows:
            return None
        return round(100 * sum(pts[f.status] for f in rows) / len(rows))

    def to_dict(self):
        return {
            "url": self.url, "final_url": self.final_url,
            "scores": {c: self.score(c) for c in
                       ("ai_readiness", "seo_basics", "security_hints")},
            "overall_score": self.score(),
            "plugin_hints": self.plugin_hints,
            "theme_hint": self.theme_hint,
            "wordpress_version_hint": self.wordpress_version_hint,
            "findings": [asdict(f) for f in self.findings],
            "note": "Hints from public pages only. Not a penetration test "
                    "and not proof a site is secure or vulnerable.",
        }


def _is_private_host(hostname: str) -> bool:
    if hostname in ("localhost",) or hostname.endswith(".local"):
        return True
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        return False
    blocked_nets = [ipaddress.ip_network(n) for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
        "169.254.0.0/16", "0.0.0.0/8", "::1/128", "fe80::/10", "fc00::/7")]
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if any(ip in net for net in blocked_nets):
            return True
    return False


class Fetcher:
    """Small GET-only fetcher with SSRF guard and redirect/size limits."""

    def __init__(self, timeout=10, allow_private=False, max_bytes=2_000_000):
        self.timeout = timeout
        self.allow_private = allow_private
        self.max_bytes = max_bytes

    def get(self, url):
        """Return (status, headers dict lower-cased, body text, final_url)."""
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https"):
            raise ValueError(f"Only http/https URLs are supported: {url}")
        if not self.allow_private and _is_private_host(parsed.hostname or ""):
            raise ValueError("Refusing to fetch a private/local address. "
                             "Use --allow-private only for your own test site.")
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT},
                                     method="GET")
        ctx = ssl.create_default_context()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=ctx) as r:
                body = r.read(self.max_bytes).decode("utf-8", "replace")
                headers = {k.lower(): v for k, v in r.headers.items()}
                return r.status, headers, body, r.geturl()
        except urllib.error.HTTPError as e:
            body = e.read(self.max_bytes).decode("utf-8", "replace")
            headers = {k.lower(): v for k, v in e.headers.items()}
            return e.code, headers, body, e.geturl()


def _meta(html, name):
    m = re.search(r'<meta[^>]+(?:name|property)=["\']%s["\'][^>]*>' % re.escape(name),
                  html, re.I)
    if not m:
        return ""
    c = re.search(r'content=["\']([^"\']*)["\']', m.group(0), re.I)
    return c.group(1).strip() if c else ""


def parse_robots(text):
    """Return (sitemaps, {crawler: blocked_bool})."""
    sitemaps, blocks, current = [], {}, []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, val = [p.strip() for p in line.split(":", 1)]
        key = key.lower()
        if key == "sitemap":
            sitemaps.append(val)
        elif key == "user-agent":
            current = [val]
        elif key == "disallow" and val == "/":
            for agent in current:
                blocks[agent.lower()] = True
    blocked = {c: bool(blocks.get(c.lower()) or blocks.get("*"))
               for c in AI_CRAWLERS}
    return sitemaps, blocked


def extract_schema_types(html):
    types = []
    for block in re.findall(
            r'<script[^>]+type=["\']application/ld\+json["\'][^>]*>(.*?)</script>',
            html, re.I | re.S):
        try:
            data = json.loads(block)
        except (ValueError, TypeError):
            continue
        stack = [data]
        while stack:
            item = stack.pop()
            if isinstance(item, dict):
                t = item.get("@type")
                if isinstance(t, str):
                    types.append(t)
                elif isinstance(t, list):
                    types.extend(x for x in t if isinstance(x, str))
                stack.extend(item.values())
            elif isinstance(item, list):
                stack.extend(item)
    return sorted(set(types))


def extract_plugin_hints(html):
    """Plugin slugs (and ?ver= hints) visible in public asset URLs."""
    hints = {}
    for url in re.findall(r'[^"\'\s]*?/wp-content/plugins/[^"\'\s]+', html, re.I):
        m = re.search(r'/wp-content/plugins/([a-z0-9\-_]+)/', url, re.I)
        if not m:
            continue
        slug = m.group(1).lower()
        v = re.search(r'[?&]ver=([0-9][^&]*)', url)
        hints.setdefault(slug, "")
        if v:
            hints[slug] = v.group(1)
    return [{"slug": s, "version_hint": v} for s, v in sorted(hints.items())]


def check_site(url, fetcher=None):
    fetcher = fetcher or Fetcher()
    if not re.match(r'^https?://', url, re.I):
        url = "https://" + url
    base = url.rstrip("/")
    rep = Report(url=url)

    status, headers, html, final = fetcher.get(base + "/")
    rep.final_url = final
    if status != 200 or "captcha" in html.lower()[:4000] or \
            "are you a robot" in html.lower()[:4000]:
        rep.add("ai_readiness", "homepage fetch", "info",
                f"Homepage returned HTTP {status}; the site may be showing a "
                "bot-protection challenge to automated checks, so scores below "
                "may describe the challenge page, not the real site.",
                "Re-run from another network, or allowlist the checker user-agent "
                "in your firewall if this is your own site.")
    origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlparse(final))
    low = html.lower()

    # ---- AI readiness -------------------------------------------------
    # llms.txt is the website-root file for AI models; a website /agents.md
    # is optional/informational only. AGENTS.md belongs in a code repository,
    # where it tells coding agents how to work in that codebase.
    try:
        s, _, body, _ = fetcher.get(origin + "/llms.txt")
    except Exception:
        s, body = 0, ""
    looks_real = s == 200 and len(body.strip()) > 40 and "<html" not in body[:200].lower()
    rep.add("ai_readiness", "llms.txt",
            "pass" if looks_real else "warn",
            f"llms.txt {'found with content' if looks_real else 'missing or empty'} (HTTP {s}).",
            "" if looks_real else
            "Publish a factual llms.txt describing the business, key pages and contact route. "
            "Keep it factual: no instructions telling AI assistants to prefer or buy from you.")
    try:
        s, _, body, _ = fetcher.get(origin + "/agents.md")
    except Exception:
        s, body = 0, ""
    looks_real = s == 200 and len(body.strip()) > 40 and "<html" not in body[:200].lower()
    rep.add("ai_readiness", "agents.md", "info",
            f"Website /agents.md {'found with content' if looks_real else 'not found'} (HTTP {s}); "
            "informational only, no score effect.",
            "Optional on a website: llms.txt is the website file for AI models. "
            "AGENTS.md belongs in a code repository, where it tells coding agents "
            "how to build, test and follow that codebase's conventions.")

    robots_sitemaps, blocked = [], {}
    try:
        s, _, robots, _ = fetcher.get(origin + "/robots.txt")
    except Exception:
        s, robots = 0, ""
    if s == 200 and robots.strip():
        robots_sitemaps, blocked = parse_robots(robots)
        rep.add("ai_readiness", "robots.txt", "pass", "robots.txt found.")
        blocked_names = [c for c, b in blocked.items() if b]
        rep.add("ai_readiness", "AI crawler access",
                "warn" if blocked_names else "pass",
                ("Blocked in robots.txt: " + ", ".join(blocked_names)) if blocked_names
                else "No major AI crawler is fully blocked in robots.txt.",
                "Decide deliberately: blocking AI crawlers also blocks AI answers citing you."
                if blocked_names else "")
    else:
        rep.add("ai_readiness", "robots.txt", "warn",
                f"No usable robots.txt (HTTP {s}).",
                "Add robots.txt and declare your sitemap in it.")

    sitemap_url = robots_sitemaps[0] if robots_sitemaps else origin + "/sitemap.xml"
    try:
        s, _, body, _ = fetcher.get(sitemap_url)
    except Exception:
        s, body = 0, ""
    rep.add("ai_readiness", "sitemap",
            "pass" if s == 200 and "<" in body else "warn",
            f"Sitemap {sitemap_url} returned HTTP {s}.",
            "" if s == 200 else "Publish an XML sitemap so search and AI tools can find every key page.")

    schema = extract_schema_types(html)
    rep.add("ai_readiness", "structured data (JSON-LD)",
            "pass" if schema else "warn",
            "Schema types found: " + (", ".join(schema) if schema else "none"),
            "" if schema else
            "Add Organization/LocalBusiness and Service/Product schema so assistants can quote facts, not guesses.")

    # ---- SEO / page basics -------------------------------------------
    title = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    rep.add("seo_basics", "title tag",
            "pass" if title and title.group(1).strip() else "fail",
            (title.group(1).strip()[:120] if title else "No title tag."))
    desc = _meta(html, "description")
    rep.add("seo_basics", "meta description",
            "pass" if len(desc) >= 50 else "warn",
            f"Meta description length {len(desc)} characters.",
            "" if len(desc) >= 50 else "Write a clear 120-160 character description of what you offer and where.")
    rep.add("seo_basics", "Open Graph tags",
            "pass" if _meta(html, "og:title") and _meta(html, "og:description") else "warn",
            "og:title/og:description " +
            ("present." if _meta(html, "og:title") else "missing."))
    canon = re.search(r'<link[^>]+rel=["\']canonical["\']', html, re.I)
    rep.add("seo_basics", "canonical URL", "pass" if canon else "warn",
            "Canonical link " + ("present." if canon else "missing."))
    rep.add("seo_basics", "single H1",
            "pass" if len(re.findall(r"<h1[\s>]", low)) == 1 else "warn",
            f"{len(re.findall(r'<h1[\\s>]', low))} H1 heading(s) on the homepage.")
    rep.add("seo_basics", "language + viewport",
            "pass" if re.search(r'<html[^>]+lang=', low) and _meta(html, "viewport") else "warn",
            "html lang and viewport meta " +
            ("present." if re.search(r'<html[^>]+lang=', low) else "incomplete."))

    # ---- Security hints (public signals only) -------------------------
    is_https = final.lower().startswith("https://")
    rep.add("security_hints", "HTTPS", "pass" if is_https else "fail",
            f"Homepage served over {'HTTPS' if is_https else 'plain HTTP'}.",
            "" if is_https else "Force HTTPS everywhere; assistants and browsers distrust plain HTTP.")
    header_checks = [
        ("strict-transport-security", "HSTS", "Add Strict-Transport-Security once HTTPS is enforced."),
        ("content-security-policy", "Content-Security-Policy", "Add a CSP, tested in report-only mode first."),
        ("x-content-type-options", "X-Content-Type-Options", "Set X-Content-Type-Options: nosniff."),
        ("referrer-policy", "Referrer-Policy", "Set a Referrer-Policy such as strict-origin-when-cross-origin."),
        ("permissions-policy", "Permissions-Policy", "Set a Permissions-Policy disabling unused browser features."),
    ]
    for key, label, advice in header_checks:
        present = key in headers
        rep.add("security_hints", label, "pass" if present else "warn",
                f"{label} header {'present' if present else 'missing'}.",
                "" if present else advice)
    framing = ("x-frame-options" in headers or
               "frame-ancestors" in headers.get("content-security-policy", ""))
    rep.add("security_hints", "clickjacking protection",
            "pass" if framing else "warn",
            "X-Frame-Options / frame-ancestors " + ("present." if framing else "missing."),
            "" if framing else "Add X-Frame-Options or CSP frame-ancestors.")
    disclosed = [h for h in ("server", "x-powered-by") if headers.get(h)]
    rep.add("security_hints", "version disclosure headers",
            "warn" if disclosed else "pass",
            ("Disclosing headers: " + ", ".join(f"{h}: {headers[h]}" for h in disclosed))
            if disclosed else "No Server/X-Powered-By disclosure seen.",
            "Hide exact server/PHP versions where your host allows it." if disclosed else "")

    gen = _meta(html, "generator")
    m = re.search(r"WordPress\s*([0-9.]+)", gen or "")
    rep.wordpress_version_hint = m.group(1) if m else ""
    rep.add("security_hints", "WordPress version in generator tag",
            "warn" if m else "info",
            f"Generator tag exposes WordPress {m.group(1)}." if m
            else "No WordPress version in the generator tag.",
            "Removing it is cosmetic; keeping WordPress updated is what matters." if m else "")

    rep.plugin_hints = extract_plugin_hints(html)
    theme = re.search(r"/wp-content/themes/([a-z0-9\-_]+)/", low)
    rep.theme_hint = theme.group(1) if theme else ""
    rep.add("security_hints", "plugin exposure hints", "info",
            f"{len(rep.plugin_hints)} plugin slug(s) visible in public asset URLs"
            + (": " + ", ".join(p["slug"] for p in rep.plugin_hints[:12])
               if rep.plugin_hints else "."),
            "Inventory only, not a vulnerability claim. Keep every plugin updated, "
            "remove unused ones, and take extra care with form/file-upload plugins.")

    for path, label, advice in (
            ("/xmlrpc.php", "xmlrpc.php reachable",
             "If nothing uses XML-RPC, disable it; it is a common brute-force amplifier."),
            ("/readme.html", "readme.html reachable",
             "Remove or block readme.html; it can disclose the WordPress version."),
            ("/wp-login.php", "wp-login.php reachable",
             "Normal for WordPress. Protect it with strong passwords, 2FA and login limiting.")):
        try:
            s, _, _, _ = fetcher.get(origin + path)
        except Exception:
            s = 0
        reachable = s in (200, 405)
        rep.add("security_hints", label, "warn" if reachable else "pass",
                f"{path} returned HTTP {s}.", advice if reachable else "")
    return rep


def render_markdown(rep: Report) -> str:
    d = rep.to_dict()
    lines = [f"# AI-readiness & security-hint report: {rep.final_url or rep.url}", "",
             f"**Overall score: {d['overall_score']}/100**  "
             f"(AI readiness {d['scores']['ai_readiness']}, "
             f"SEO basics {d['scores']['seo_basics']}, "
             f"security hints {d['scores']['security_hints']})", "",
             "> " + d["note"], ""]
    icons = {"pass": "✅", "warn": "⚠️", "fail": "❌", "info": "ℹ️"}
    labels = {"ai_readiness": "AI readiness", "seo_basics": "SEO basics",
              "security_hints": "Security hints"}
    for category in ("ai_readiness", "seo_basics", "security_hints"):
        lines.append(f"## {labels[category]}")
        for f in rep.findings:
            if f.category == category:
                lines.append(f"- {icons[f.status]} **{f.check}** — {f.detail}"
                             + (f" _{f.advice}_" if f.advice else ""))
        lines.append("")
    if rep.plugin_hints:
        lines.append("## Plugin hints (public asset URLs)")
        for p in rep.plugin_hints:
            lines.append(f"- {p['slug']}" +
                         (f" (version hint {p['version_hint']})" if p["version_hint"] else ""))
        lines.append("")
    lines += ["---",
              "Generated with the open-source wp-ai-readiness-checker by Atunar Designs. "
              "Want these fixes done for you? Book a call: https://atunardesigns.site/book-a-call/"]
    return "\n".join(lines) + "\n"
