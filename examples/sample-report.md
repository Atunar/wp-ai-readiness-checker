<!-- Generated against the local test fixture, not a real site. -->
# AI-readiness & security-hint report: https://example-clinic.test/

**Overall score: 78/100**  (AI readiness 90, SEO basics 100, security hints 62)

> Hints from public pages only. Not a penetration test and not proof a site is secure or vulnerable.

## Ai Readiness
- ✅ **llms.txt** — llms.txt found with content (HTTP 200).
- ℹ️ **agents.md** — Website /agents.md not found (HTTP 404); informational only, no score effect. _Optional on a website: llms.txt is the website file for AI models. AGENTS.md belongs in a code repository, where it tells coding agents how to build, test and follow that codebase's conventions._
- ✅ **robots.txt** — robots.txt found.
- ⚠️ **AI crawler access** — Blocked in robots.txt: GPTBot _Decide deliberately: blocking AI crawlers also blocks AI answers citing you._
- ✅ **sitemap** — Sitemap https://example-clinic.test/sitemap.xml returned HTTP 200.
- ✅ **structured data (JSON-LD)** — Schema types found: LocalBusiness

## Seo Basics
- ✅ **title tag** — Example Clinic | Dental care in Leeds
- ✅ **meta description** — Meta description length 102 characters.
- ✅ **Open Graph tags** — og:title/og:description present.
- ✅ **canonical URL** — Canonical link present.
- ✅ **single H1** — 1 H1 heading(s) on the homepage.
- ✅ **language + viewport** — html lang and viewport meta present.

## Security Hints
- ❌ **HTTPS** — Homepage served over plain HTTP. _Force HTTPS everywhere; assistants and browsers distrust plain HTTP._
- ✅ **HSTS** — HSTS header present.
- ⚠️ **Content-Security-Policy** — Content-Security-Policy header missing. _Add a CSP, tested in report-only mode first._
- ✅ **X-Content-Type-Options** — X-Content-Type-Options header present.
- ⚠️ **Referrer-Policy** — Referrer-Policy header missing. _Set a Referrer-Policy such as strict-origin-when-cross-origin._
- ⚠️ **Permissions-Policy** — Permissions-Policy header missing. _Set a Permissions-Policy disabling unused browser features._
- ✅ **clickjacking protection** — X-Frame-Options / frame-ancestors present.
- ⚠️ **version disclosure headers** — Disclosing headers: server: BaseHTTP/0.6 Python/3.12.3 _Hide exact server/PHP versions where your host allows it._
- ⚠️ **WordPress version in generator tag** — Generator tag exposes WordPress 6.8. _Removing it is cosmetic; keeping WordPress updated is what matters._
- ℹ️ **plugin exposure hints** — 2 plugin slug(s) visible in public asset URLs: contact-form-7, elementor _Inventory only, not a vulnerability claim. Keep every plugin updated, remove unused ones, and take extra care with form/file-upload plugins._
- ⚠️ **xmlrpc.php reachable** — /xmlrpc.php returned HTTP 405. _If nothing uses XML-RPC, disable it; it is a common brute-force amplifier._
- ✅ **readme.html reachable** — /readme.html returned HTTP 404.
- ⚠️ **wp-login.php reachable** — /wp-login.php returned HTTP 200. _Normal for WordPress. Protect it with strong passwords, 2FA and login limiting._

## Plugin hints (public asset URLs)
- contact-form-7 (version hint 5.9)
- elementor (version hint 3.25.1)

---
Generated with the open-source wp-ai-readiness-checker by Atunar Designs. Want these fixes done for you? Book a call: https://atunardesigns.site/book-a-call/
