import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from wp_ai_checker.checker import (Fetcher, check_site, extract_plugin_hints,
                                  extract_schema_types, parse_robots,
                                  render_markdown)

HOME = """<!doctype html><html lang="en"><head>
<title>Example Clinic | Dental care in Leeds</title>
<meta name="description" content="Example Clinic offers gentle dental care, implants and whitening in Leeds. Book online in two minutes.">
<meta property="og:title" content="Example Clinic">
<meta property="og:description" content="Dental care in Leeds">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="WordPress 6.8">
<link rel="canonical" href="/">
<link rel="stylesheet" href="/wp-content/plugins/elementor/assets/x.css?ver=3.25.1">
<script src="/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.9"></script>
<link rel="stylesheet" href="/wp-content/themes/hello-elementor/style.css">
<script type="application/ld+json">{"@type":"LocalBusiness","name":"Example Clinic"}</script>
</head><body><h1>Dental care in Leeds</h1></body></html>"""

PAGES = {
    "/": (200, HOME, {"Strict-Transport-Security": "max-age=31536000",
                      "X-Content-Type-Options": "nosniff",
                      "X-Frame-Options": "SAMEORIGIN"}),
    "/llms.txt": (200, "# Example Clinic\n> Dental clinic in Leeds.\n- [Book](/book)\n" * 2, {}),
    "/agents.md": (404, "not found", {}),
    "/robots.txt": (200, "User-agent: GPTBot\nDisallow: /\nSitemap: /sitemap.xml\n", {}),
    "/sitemap.xml": (200, "<urlset></urlset>", {}),
    "/xmlrpc.php": (405, "", {}),
    "/readme.html": (404, "", {}),
    "/wp-login.php": (200, "login", {}),
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        status, body, headers = PAGES.get(self.path, (404, "", {}))
        if self.path == "/robots.txt":
            body = body.replace("/sitemap.xml",
                                f"http://127.0.0.1:{self.server.server_port}/sitemap.xml")
        data = body.encode()
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class CheckerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_port
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.rep = check_site(f"http://127.0.0.1:{cls.port}",
                             Fetcher(allow_private=True))

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def finding(self, check):
        return next(f for f in self.rep.findings if f.check == check)

    def test_llms_pass_agents_info_only(self):
        self.assertEqual(self.finding("llms.txt").status, "pass")
        self.assertEqual(self.finding("agents.md").status, "info")
        self.assertIn("no score effect", self.finding("agents.md").detail)
        self.assertIn("llms.txt is the website file", self.finding("agents.md").advice)
        self.assertIn("code repository", self.finding("agents.md").advice)

    def test_ai_crawler_block_detected(self):
        self.assertEqual(self.finding("AI crawler access").status, "warn")
        self.assertIn("GPTBot", self.finding("AI crawler access").detail)

    def test_schema_and_plugins(self):
        self.assertIn("LocalBusiness",
                      self.finding("structured data (JSON-LD)").detail)
        slugs = {p["slug"]: p["version_hint"] for p in self.rep.plugin_hints}
        self.assertEqual(slugs["elementor"], "3.25.1")
        self.assertEqual(self.rep.theme_hint, "hello-elementor")
        self.assertEqual(self.rep.wordpress_version_hint, "6.8")

    def test_security_hints(self):
        self.assertEqual(self.finding("HSTS").status, "pass")
        self.assertEqual(self.finding("Content-Security-Policy").status, "warn")
        self.assertEqual(self.finding("xmlrpc.php reachable").status, "warn")
        self.assertEqual(self.finding("readme.html reachable").status, "pass")
        self.assertEqual(self.finding("HTTPS").status, "fail")  # local http fixture

    def test_scores_and_markdown(self):
        self.assertIsNotNone(self.rep.score())
        md = render_markdown(self.rep)
        self.assertIn("Overall score", md)
        self.assertIn("not a penetration test", md.lower())

    def test_private_address_refused_by_default(self):
        with self.assertRaises(ValueError):
            Fetcher().get("http://127.0.0.1:9/")

    def test_parsers(self):
        sitemaps, blocked = parse_robots("User-agent: *\nDisallow: /\nSitemap: https://x.test/s.xml")
        self.assertEqual(sitemaps, ["https://x.test/s.xml"])
        self.assertTrue(all(blocked.values()))
        self.assertEqual(extract_schema_types(
            '<script type="application/ld+json">{"@graph":[{"@type":"WebSite"}]}</script>'),
            ["WebSite"])
        self.assertEqual(extract_plugin_hints(
            "/wp-content/plugins/akismet/a.js?ver=5.3")[0]["slug"], "akismet")


if __name__ == "__main__":
    unittest.main()
