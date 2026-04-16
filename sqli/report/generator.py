"""
SQLi Report Generator
----------------------
Produces bug-bounty ready reports from scan results.
"""

import json
import datetime


SEVERITY_MAP = {
    "error_based":   "Critical",
    "union_based":   "Critical",
    "boolean_blind": "High",
    "time_based":    "High",
    "oob":           "High",
}

REMEDIATION = """
## Remediation

1. **Use parameterized queries / prepared statements** — never concatenate user input into SQL
2. **Use an ORM** (SQLAlchemy, Hibernate, ActiveRecord) — abstracts raw queries
3. **Input validation** — whitelist expected types/lengths before querying
4. **Least privilege** — DB user should only have SELECT on required tables
5. **WAF** — add as defense-in-depth, not as primary mitigation
6. **Error handling** — never expose raw DB errors to users
7. **Audit logging** — log all DB queries for anomaly detection
"""


def generate(results: dict, output_prefix: str = "sqli_report") -> dict:
    now = datetime.datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    json_path = f"{output_prefix}_{now}.json"
    md_path   = f"{output_prefix}_{now}.md"

    # JSON
    with open(json_path, "w") as f:
        json.dump(results, f, indent=2, default=str)

    # Markdown
    findings = results.get("findings", [])
    lines = []
    lines.append("# SQL Injection Vulnerability Report\n")
    lines.append(f"**Target:** `{results.get('url', '')}`  ")
    lines.append(f"**Date:** {results.get('start_time', '')}  ")
    lines.append(f"**Findings:** {len(findings)}  ")
    lines.append(f"**DB Engine:** {results.get('db_fingerprint', 'Unknown')}  ")
    waf = results.get("waf", {}).get("final", {})
    lines.append(f"**WAF:** {waf.get('name') or 'None detected'}  \n")
    lines.append("---\n")

    for i, f in enumerate(findings, 1):
        sev = SEVERITY_MAP.get(f.get("technique", ""), "High")
        lines.append(f"## Finding #{i} — {sev} — {f['param']} ({f['location']})\n")
        lines.append(f"| Field | Value |")
        lines.append(f"|-------|-------|")
        lines.append(f"| **Parameter** | `{f['param']}` |")
        lines.append(f"| **Location** | {f['location']} |")
        lines.append(f"| **Technique** | {f.get('technique')} |")
        lines.append(f"| **Severity** | {sev} |")
        lines.append(f"| **DB Engine** | {f.get('db_engine') or 'Unknown'} |")
        lines.append(f"| **WAF Bypassed** | {f.get('waf') or 'N/A'} |\n")

        if f.get("extracted"):
            lines.append("### Extracted Data\n")
            lines.append("| Key | Value |")
            lines.append("|-----|-------|")
            for k, v in f["extracted"].items():
                if v:
                    lines.append(f"| {k} | `{v}` |")
            lines.append("")

        lines.append("---\n")

    lines.append(REMEDIATION)

    with open(md_path, "w") as f:
        f.write("\n".join(lines))

    return {"json": json_path, "markdown": md_path}
