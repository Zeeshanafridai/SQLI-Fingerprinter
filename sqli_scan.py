#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║           SQLi FINGERPRINTER  —  by Z33                      ║
║       github.com/yourhandle/sqli-fingerprinter               ║
╚══════════════════════════════════════════════════════════════╝

The deepest SQLi scanner you'll ever use.
Finds bugs in places sqlmap misses.
"""

import argparse
import sys
import os
import json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from sqli.scanner import scan
from sqli.core import R, G, Y, C, DIM, BOLD, RST
from sqli.report.generator import generate as gen_report

BANNER = f"""
{R}
  ███████╗ ██████╗ ██╗     ██╗    ███████╗██╗███╗   ██╗ ██████╗ ███████╗██████╗
  ██╔════╝██╔═══██╗██║     ██║    ██╔════╝██║████╗  ██║██╔════╝ ██╔════╝██╔══██╗
  ███████╗██║   ██║██║     ██║    █████╗  ██║██╔██╗ ██║██║  ███╗█████╗  ██████╔╝
  ╚════██║██║▄▄ ██║██║     ██║    ██╔══╝  ██║██║╚██╗██║██║   ██║██╔══╝  ██╔══██╗
  ███████║╚██████╔╝███████╗██║    ██║     ██║██║ ╚████║╚██████╔╝███████╗██║  ██║
  ╚══════╝ ╚══▀▀═╝ ╚══════╝╚═╝    ╚═╝     ╚═╝╚═╝  ╚═══╝ ╚═════╝ ╚══════╝╚═╝  ╚═╝
{RST}{DIM}  Deep SQLi Fingerprinter — Error / Union / Boolean / Time / OOB — WAF Bypass Built-in{RST}
"""


def main():
    print(BANNER)

    parser = argparse.ArgumentParser(
        prog="sqli-fingerprinter",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Deep SQL injection scanner with WAF bypass and data extraction"
    )

    # Target
    parser.add_argument("-u", "--url",        required=True, help="Target URL")
    parser.add_argument("-m", "--method",     default="GET",  help="HTTP method (default: GET)")
    parser.add_argument("-d", "--data",       help="POST body string (e.g. 'id=1&name=test')")
    parser.add_argument("--content-type",     default="application/x-www-form-urlencoded")
    parser.add_argument("-c", "--cookies",    help="Session cookies")
    parser.add_argument("-H", "--header",     action="append", help="Extra header (Name: Value)")
    parser.add_argument("-p", "--param",      action="append", help="Specific param name(s) to test")

    # Detection options
    parser.add_argument("--db",               help="Known DB type (mysql/pgsql/mssql/oracle/sqlite)")
    parser.add_argument("--technique",        action="append",
                        choices=["error", "union", "boolean", "time", "oob"],
                        help="Techniques to use (default: all)")
    parser.add_argument("--delay",            type=int, default=5,
                        help="Time-based delay in seconds (default: 5)")
    parser.add_argument("--collab",           help="OOB collaborator domain (e.g. xyz.burpcollaborator.net)")

    # Bypass options
    parser.add_argument("--tamper",           action="store_true",
                        help="Force WAF bypass tamper encoding")
    parser.add_argument("--check-headers",    action="store_true",
                        help="Also test HTTP headers as injection points")

    # Behavior
    parser.add_argument("--fast",             action="store_true",
                        help="Stop after first confirmed finding per param")
    parser.add_argument("--no-extract",       action="store_true",
                        help="Skip data extraction (detection only)")
    parser.add_argument("--threads",          type=int, default=1)

    # Output
    parser.add_argument("--report",          action="store_true",
                        help="Generate Markdown + JSON report")
    parser.add_argument("--report-prefix",   default="sqli_report")
    parser.add_argument("-o", "--output",    help="Save raw JSON results to file")
    parser.add_argument("-q", "--quiet",     action="store_true")

    args = parser.parse_args()

    # Build params list if specified
    params = None
    if args.param:
        params = [{"name": p, "value": "1", "location": "url", "method": args.method}
                  for p in args.param]

    # Map technique short names
    tech_map = {
        "error":   "error_based",
        "union":   "union_based",
        "boolean": "boolean_blind",
        "time":    "time_based",
        "oob":     "oob",
    }
    techniques = [tech_map[t] for t in args.technique] if args.technique else None

    # Parse headers
    headers = {}
    if args.header:
        for h in args.header:
            if ":" in h:
                k, v = h.split(":", 1)
                headers[k.strip()] = v.strip()

    # Run scan
    results = scan(
        url=args.url,
        method=args.method.upper(),
        cookies=args.cookies,
        headers=headers or None,
        body=args.data,
        content_type=args.content_type,
        params=params,
        db_hint=args.db,
        collab=args.collab,
        techniques=techniques,
        tamper=args.tamper,
        check_headers=args.check_headers,
        delay=args.delay,
        fast=args.fast,
        extract=not args.no_extract,
        threads=args.threads,
        verbose=not args.quiet,
    )

    # Report
    if args.report:
        paths = gen_report(results, args.report_prefix)
        print(f"\n{C}[*] Reports:{RST}")
        print(f"    JSON     : {paths['json']}")
        print(f"    Markdown : {paths['markdown']}")

    # Output
    if args.output:
        with open(args.output, "w") as f:
            json.dump(results, f, indent=2, default=str)
        print(f"\n{G}[+] Results saved to {args.output}{RST}")

    return results


if __name__ == "__main__":
    main()
