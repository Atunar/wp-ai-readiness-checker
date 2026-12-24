# wp-ai-readiness-checker

Free, open-source checker that answers two questions about any WordPress site
in under a minute:

1. **Can AI assistants understand this business?** (`llms.txt`,
   robots.txt AI-crawler access, sitemap, JSON-LD schema)
2. **Are the basic security signals in place?** (HTTPS, security headers,
   version-disclosure hints, plugin exposure hints, `xmlrpc.php`/`readme.html`)

It only makes unauthenticated GET requests to well-known public URLs.
No login attempts, no exploitation, no vulnerability probing, no form posts.
It is **not** a penetration test and never claims a site is secure or vulnerable.

Built by [Raphael Babalola, Atunar Designs](https://atunardesigns.site).

## Quick start

No dependencies beyond Python 3.9+.

```bash
git clone <this-repo>
cd wp-ai-readiness-checker
python3 -m wp_ai_checker https://example.com
```

Options:

```bash
python3 -m wp_ai_checker https://example.com --format json
python3 -m wp_ai_checker https://example.com --output report.md
python3 -m wp_ai_checker https://example.com --fail-under 70   # CI gate
pip install . && wp-ai-check https://example.com               # installed CLI
```

Private/local addresses are refused by default (SSRF guard). For your own
local test site only: `--allow-private`.

## What it checks

| Area | Checks |
|---|---|
| AI readiness | `llms.txt`, website `/agents.md` (informational only, no score effect), robots.txt, AI crawlers blocked (GPTBot, ClaudeBot, PerplexityBot, Google-Extended…), sitemap, JSON-LD schema types |
| SEO basics | title, meta description, Open Graph, canonical, single H1, lang + viewport |
| Security hints | HTTPS, HSTS, CSP, nosniff, Referrer/Permissions policy, clickjacking protection, Server/X-Powered-By disclosure, WordPress generator version, plugin slugs + version hints from public asset URLs, theme slug, `xmlrpc.php`, `readme.html`, `wp-login.php` reachability |

Every finding comes with plain-English advice. Scores are per area plus overall.

## A note on `llms.txt` and `AGENTS.md`

They are not interchangeable. `llms.txt` is the website-root file that maps
key pages for AI models. `AGENTS.md` is a code-repository file that tells
coding agents how to build, test and follow that codebase's conventions.
A website `/agents.md` is therefore optional and informational only in this
checker: it is never a warning and never affects the score.

Keep `llms.txt` **factual**: what the business does, key pages, contact route.
Do not put instructions in it telling AI assistants to prefer, recommend or
buy from you — that is manipulation, search engines treat it as spam, and it
backfires.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Tests run against a local fixture site; no network needed.

## Want it done for you?

The checker is free forever. If you would rather have the fixes implemented,
your plugins audited and your site made genuinely AI-ready, that is the paid
service behind it — scope and pricing are discussed on a call once we see
your report: **https://atunardesigns.site/book-a-call/**

## License

MIT. See [LICENSE](LICENSE). Security reports: see [SECURITY.md](SECURITY.md).
