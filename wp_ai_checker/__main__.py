import argparse
import json
import sys

from .checker import Fetcher, check_site, render_markdown


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="wp-ai-check",
        description="Safe public AI-readiness + security-hint check for a WordPress site.")
    p.add_argument("url", help="Site URL, e.g. https://example.com")
    p.add_argument("--format", choices=("markdown", "json"), default="markdown")
    p.add_argument("--output", help="Write report to this file instead of stdout")
    p.add_argument("--timeout", type=float, default=10)
    p.add_argument("--allow-private", action="store_true",
                   help="Allow localhost/private addresses (only for your own test site)")
    p.add_argument("--fail-under", type=int, default=None,
                   help="Exit 2 if the overall score is below this value (CI use)")
    args = p.parse_args(argv)

    fetcher = Fetcher(timeout=args.timeout, allow_private=args.allow_private)
    try:
        rep = check_site(args.url, fetcher)
    except Exception as exc:  # network / guard errors are reported, not hidden
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    text = (json.dumps(rep.to_dict(), indent=2) if args.format == "json"
            else render_markdown(rep))
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"Report written to {args.output} (overall score {rep.score()}/100)")
    else:
        print(text)
    if args.fail_under is not None and (rep.score() or 0) < args.fail_under:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
