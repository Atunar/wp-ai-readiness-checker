# AGENTS.md

Guidance for coding agents working in this repository.

## Project
Safe, public-only WordPress AI-readiness and security-signals checker.
Python 3.9+, no runtime dependencies.

## Run and test
- Run: `python3 -m wp_ai_checker https://example.com`
- Tests: `python3 -m unittest discover -s tests -v`
- Tests use a local fixture; do not add tests that need the live network.

## Safety rules
- Unauthenticated GET requests to well-known public URLs only.
- No login attempts, exploitation, vulnerability probing or form posts.
- Keep the SSRF guard: private/local addresses refused unless `--allow-private`
  is explicitly passed for the user's own test site.
- Never claim a site is secure or vulnerable; findings are public hints only.
- No secrets, credentials or private site data in code, tests or examples.
- Website `/agents.md` is informational only and must never affect the score;
  `llms.txt` is the website file, `AGENTS.md` belongs in a code repository.

## Conventions
- Keep the checker dependency-free and readable; plain-English advice.
- Update README, sample report, tests and CHANGELOG together when behaviour changes.
- No published pricing; the done-for-you path is a booking call only.
