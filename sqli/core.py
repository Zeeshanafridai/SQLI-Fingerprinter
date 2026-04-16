"""
Core HTTP engine with response intelligence.
Tracks timing, size diffs, error patterns, DOM changes.
"""

import urllib.request
import urllib.parse
import urllib.error
import ssl
import time
import socket
import hashlib
import difflib
import re
from typing import Optional

SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE

# Colors
R    = "\033[91m"
G    = "\033[92m"
Y    = "\033[93m"
B    = "\033[94m"
M    = "\033[95m"
C    = "\033[96m"
W    = "\033[97m"
DIM  = "\033[90m"
BOLD = "\033[1m"
RST  = "\033[0m"

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/122.0.0.0 Safari/537.36"
)

# DB-specific error signatures — the heart of fingerprinting
DB_ERROR_PATTERNS = {
    "MySQL": [
        r"you have an error in your sql syntax",
        r"warning: mysql_",
        r"mysql_fetch_array\(\)",
        r"mysql_num_rows\(\)",
        r"supplied argument is not a valid mysql",
        r"column count doesn't match",
        r"unknown column '.*' in 'field list'",
        r"table '.*' doesn't exist",
        r"com\.mysql\.jdbc\.exceptions",
        r"org\.hibernate\.exception",
        r"integrity constraint violation",
        r"1064.*you have an error",
        r"1146.*table.*doesn't exist",
        r"1054.*unknown column",
        r"check the manual that corresponds to your mysql",
    ],
    "PostgreSQL": [
        r"pg_query\(\):",
        r"pg_exec\(\):",
        r"postgresql.*error",
        r"warning.*pg_",
        r"valid postgresql result",
        r"npgsql\.",
        r"pgsqlexception",
        r"org\.postgresql\.util\.psqlexception",
        r"error: parser: parse error at or near",
        r"unterminated quoted string at or near",
        r"syntax error at or near",
        r"column \".*\" does not exist",
        r"relation \".*\" does not exist",
        r"operator does not exist",
    ],
    "MSSQL": [
        r"driver\[sql server\]",
        r"odbc sql server driver",
        r"odbc driver \d+ for sql server",
        r"microsoft sql server",
        r"incorrect syntax near",
        r"unclosed quotation mark after the character string",
        r"quoted_identifier",
        r"mssqlexception",
        r"com\.microsoft\.sqlserver",
        r"sqlexception.*mssql",
        r"conversion failed when converting",
        r"arithmetic overflow error",
        r"\[microsoft\]\[odbc",
        r"sqlstate\[42000\].*mssql",
    ],
    "Oracle": [
        r"ora-\d{5}",
        r"oracle error",
        r"oracle.*driver",
        r"warning.*oci_",
        r"warning.*ora-",
        r"quoted string not properly terminated",
        r"ojdbc",
        r"com\.oracle",
        r"oracle\.jdbc",
        r"invalid identifier",
        r"missing right parenthesis",
        r"missing expression",
    ],
    "SQLite": [
        r"sqlite_exception",
        r"sqlite error",
        r"sqlite3::",
        r"system\.data\.sqlite",
        r"unrecognized token",
        r"no such table:",
        r"no such column:",
        r"sqlite.*syntax error",
        r"near \".*\": syntax error",
    ],
    "DB2": [
        r"com\.ibm\.db2",
        r"cli driver.*db2",
        r"db2 sql error",
        r"sqlcode=-\d+",
        r"sqlerrmc=",
        r"db2.*jdbc",
    ],
    "Sybase": [
        r"sybase.*error",
        r"com\.sybase",
        r"adaptive server",
        r"unclosed quote before",
    ],
    "Informix": [
        r"warning.*informix",
        r"com\.informix",
        r"informix.*error",
        r"a syntax error has occurred",
    ],
}

# Sensitive data patterns to detect in responses
SENSITIVE_PATTERNS = {
    "credentials":  [r"password", r"passwd", r"secret", r"api_key", r"apikey", r"token"],
    "pii":          [r"\b\d{3}-\d{2}-\d{4}\b", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"],
    "db_metadata":  [r"information_schema", r"sys\.tables", r"pg_catalog", r"all_tables"],
    "hash":         [r"\b[a-f0-9]{32}\b", r"\b[a-f0-9]{40}\b", r"\b[a-f0-9]{64}\b"],
    "jwt":          [r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"],
}


def request(url: str, method: str = "GET", params: dict = None,
            data: dict = None, headers: dict = None, cookies: str = None,
            timeout: int = 15, json_body: dict = None,
            raw_body: str = None) -> dict:
    """
    Full-featured HTTP request returning rich response metadata.
    """
    req_headers = {
        "User-Agent": DEFAULT_UA,
        "Accept": "text/html,application/json,*/*",
        "Accept-Language": "en-US,en;q=0.9",
        "Connection": "keep-alive",
    }
    if headers:
        req_headers.update(headers)
    if cookies:
        req_headers["Cookie"] = cookies

    # Build URL with params
    target_url = url
    if params:
        qs = urllib.parse.urlencode(params, quote_via=urllib.parse.quote)
        target_url = f"{url}?{qs}" if "?" not in url else f"{url}&{qs}"

    # Build body
    body_bytes = None
    if json_body:
        import json as _json
        body_bytes = _json.dumps(json_body).encode()
        req_headers["Content-Type"] = "application/json"
    elif data:
        body_bytes = urllib.parse.urlencode(data).encode()
        req_headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif raw_body:
        body_bytes = raw_body.encode() if isinstance(raw_body, str) else raw_body

    start = time.perf_counter()
    try:
        req = urllib.request.Request(
            target_url, data=body_bytes,
            headers=req_headers, method=method.upper()
        )
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=SSL_CTX)
        )
        with opener.open(req, timeout=timeout) as resp:
            elapsed = time.perf_counter() - start
            resp_headers = {k.lower(): v for k, v in dict(resp.headers).items()}
            body = resp.read(1024 * 1024).decode("utf-8", errors="replace")
            return _build_result(resp.status, resp_headers, body, elapsed, target_url, None)

    except urllib.error.HTTPError as e:
        elapsed = time.perf_counter() - start
        resp_headers = {k.lower(): v for k, v in dict(e.headers).items()} if e.headers else {}
        try:
            body = e.read(1024 * 512).decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return _build_result(e.code, resp_headers, body, elapsed, target_url, str(e))

    except (urllib.error.URLError, socket.timeout, Exception) as e:
        elapsed = time.perf_counter() - start
        return _build_result(0, {}, "", elapsed, target_url, str(e))


def _build_result(status, headers, body, elapsed, url, error):
    body_lower = body.lower()

    # DB error detection
    detected_db = None
    matched_errors = []
    for db, patterns in DB_ERROR_PATTERNS.items():
        for pat in patterns:
            if re.search(pat, body_lower):
                detected_db = db
                matched_errors.append(pat)

    # Sensitive data detection
    sensitive_found = {}
    for category, patterns in SENSITIVE_PATTERNS.items():
        hits = []
        for pat in patterns:
            matches = re.findall(pat, body, re.IGNORECASE)
            hits.extend(matches[:3])
        if hits:
            sensitive_found[category] = hits[:5]

    return {
        "status":         status,
        "headers":        headers,
        "body":           body,
        "body_hash":      hashlib.md5(body.encode()).hexdigest(),
        "body_length":    len(body),
        "elapsed":        round(elapsed, 3),
        "url":            url,
        "error":          error,
        "detected_db":    detected_db,
        "matched_errors": matched_errors,
        "sensitive":      sensitive_found,
        "content_type":   headers.get("content-type", ""),
        "server":         headers.get("server", ""),
        "x_powered_by":  headers.get("x-powered-by", ""),
    }


def compare_responses(baseline: dict, test: dict) -> dict:
    """
    Deep diff between baseline and test response.
    Returns structural differences useful for blind/boolean detection.
    """
    time_diff = abs(test["elapsed"] - baseline["elapsed"])
    size_diff = test["body_length"] - baseline["body_length"]
    size_pct  = abs(size_diff) / max(baseline["body_length"], 1) * 100

    # Text similarity ratio
    similarity = difflib.SequenceMatcher(
        None,
        baseline["body"][:5000],
        test["body"][:5000]
    ).ratio()

    # DOM-level differences (tag counts)
    def tag_counts(html):
        return {
            "input":  html.count("<input"),
            "form":   html.count("<form"),
            "table":  html.count("<table"),
            "tr":     html.count("<tr"),
            "td":     html.count("<td"),
            "div":    html.count("<div"),
            "error":  html.lower().count("error"),
            "warning":html.lower().count("warning"),
        }

    base_tags = tag_counts(baseline["body"])
    test_tags = tag_counts(test["body"])
    tag_diffs = {k: test_tags[k] - base_tags[k] for k in base_tags if test_tags[k] != base_tags[k]}

    return {
        "time_diff":      round(time_diff, 3),
        "size_diff":      size_diff,
        "size_pct":       round(size_pct, 1),
        "similarity":     round(similarity, 3),
        "same_hash":      baseline["body_hash"] == test["body_hash"],
        "status_changed": baseline["status"] != test["status"],
        "tag_diffs":      tag_diffs,
        "new_db_error":   test["detected_db"] and not baseline["detected_db"],
        "new_sensitive":  bool(test["sensitive"] and not baseline["sensitive"]),
    }
