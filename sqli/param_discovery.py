"""
Parameter Discovery Engine
----------------------------
Finds ALL injectable parameters automatically — not just obvious ones.

Sources:
  - URL query string parameters
  - POST form fields (application/x-www-form-urlencoded)
  - JSON body keys (application/json)
  - HTTP headers (X-Forwarded-For, User-Agent, Referer, Cookie values)
  - Path segments (REST-style /api/users/123)
  - XML body nodes
  - Multipart form fields
  - GraphQL variables
  - Custom header injection points
  - Second-order (stored) injection hints from page source
"""

import re
import json
import urllib.parse
from .core import request, R, G, Y, C, DIM, BOLD, RST

# Headers commonly injectable
INJECTABLE_HEADERS = [
    "X-Forwarded-For",
    "X-Real-IP",
    "X-Originating-IP",
    "X-Remote-IP",
    "X-Client-IP",
    "X-Host",
    "X-Custom-IP-Authorization",
    "Referer",
    "User-Agent",
    "X-Forwarded-Host",
    "X-Original-URL",
    "X-Rewrite-URL",
    "True-Client-IP",
    "CF-Connecting-IP",
    "Fastly-Client-IP",
    "X-Cluster-Client-IP",
    "Via",
    "Contact",
    "Cookie",
]

# Common parameter names to fuzz even if not in URL
COMMON_PARAMS = [
    "id", "user", "username", "name", "email", "password", "pass",
    "search", "query", "q", "s", "keyword", "term", "filter",
    "page", "p", "pg", "num", "offset", "limit", "per_page",
    "sort", "order", "orderby", "dir", "direction",
    "cat", "category", "type", "kind", "group",
    "action", "cmd", "command", "exec", "run",
    "file", "filename", "path", "dir", "folder",
    "url", "uri", "link", "redirect", "return", "next", "back",
    "lang", "locale", "language",
    "token", "key", "api_key", "apikey", "secret",
    "ref", "referrer", "source", "from",
    "view", "template", "layout", "theme",
    "debug", "test", "dev",
    "code", "hash", "sig", "signature",
    "product", "item", "article", "post", "news",
    "data", "payload", "body", "content", "text", "message",
    "date", "time", "start", "end", "from", "to",
    "format", "output", "mode",
    "account", "profile", "member", "admin",
    "report", "export", "download",
]


def extract_from_url(url: str) -> list:
    """Extract parameters from URL query string."""
    parsed = urllib.parse.urlparse(url)
    params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    return [
        {"name": k, "value": v[0] if v else "", "location": "url", "method": "GET"}
        for k, v in params.items()
    ]


def extract_from_path(url: str) -> list:
    """Extract injectable path segments (REST IDs)."""
    parsed = urllib.parse.urlparse(url)
    segments = parsed.path.split("/")
    injectable = []
    for i, seg in enumerate(segments):
        if seg and (seg.isdigit() or (len(seg) > 3 and seg.replace("-", "").replace("_", "").isalnum())):
            injectable.append({
                "name": f"path_seg_{i}",
                "value": seg,
                "location": "path",
                "path_index": i,
                "method": "GET",
            })
    return injectable


def extract_from_body(body: str, content_type: str = "") -> list:
    """Extract parameters from POST body."""
    params = []
    ct = content_type.lower()

    if "json" in ct:
        try:
            data = json.loads(body)
            params.extend(_flatten_json(data, ""))
        except Exception:
            pass
    elif "xml" in ct:
        # Basic XML node extraction
        nodes = re.findall(r'<([^/>\s]+)[^>]*>([^<]*)</\1>', body)
        for name, val in nodes:
            params.append({"name": name, "value": val, "location": "xml", "method": "POST"})
    elif "multipart" in ct:
        # Multipart field names
        names = re.findall(r'name="([^"]+)"', body)
        for name in names:
            params.append({"name": name, "value": "", "location": "multipart", "method": "POST"})
    else:
        # Form-encoded
        try:
            parsed = urllib.parse.parse_qs(body, keep_blank_values=True)
            for k, v in parsed.items():
                params.append({"name": k, "value": v[0] if v else "", "location": "form", "method": "POST"})
        except Exception:
            pass

    return params


def _flatten_json(obj, prefix: str) -> list:
    """Recursively flatten JSON to parameter list."""
    params = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else k
            if isinstance(v, (str, int, float, bool)):
                params.append({"name": key, "value": str(v), "location": "json", "method": "POST"})
            elif isinstance(v, (dict, list)):
                params.extend(_flatten_json(v, key))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            params.extend(_flatten_json(v, f"{prefix}[{i}]"))
    return params


def extract_from_cookies(cookie_str: str) -> list:
    """Extract individual cookie values as injection points."""
    params = []
    if not cookie_str:
        return params
    for pair in cookie_str.split(";"):
        pair = pair.strip()
        if "=" in pair:
            k, v = pair.split("=", 1)
            params.append({
                "name": k.strip(),
                "value": v.strip(),
                "location": "cookie",
                "method": "COOKIE",
            })
    return params


def detect_graphql(url: str, resp_body: str) -> bool:
    """Detect if endpoint is GraphQL."""
    indicators = ["__typename", "graphql", "query {", "mutation {",
                  "\"data\":", "\"errors\":", "introspection"]
    body_lower = resp_body.lower()
    url_lower = url.lower()
    return (any(i in url_lower for i in ["graphql", "/gql", "/api/graph"]) or
            sum(1 for i in indicators if i in body_lower) >= 2)


def suggest_graphql_injections(url: str) -> list:
    """Suggest GraphQL injection points."""
    return [
        {"name": "query_var", "value": "1", "location": "graphql",
         "payload_template": '{"query":"query{user(id:\\"{payload}\\"){name email}}"}'},
        {"name": "mutation_var", "value": "test", "location": "graphql",
         "payload_template": '{"query":"mutation{login(username:\\"{payload}\\",password:\\"test\\"){token}}"}'},
    ]


def discover_all(url: str, method: str = "GET", body: str = None,
                  content_type: str = "", cookies: str = None,
                  check_headers: bool = True, probe_common: bool = False,
                  verbose: bool = True) -> dict:
    """
    Comprehensive parameter discovery from all sources.
    Returns categorized parameter dict.
    """
    all_params = {
        "url":      extract_from_url(url),
        "path":     extract_from_path(url),
        "form":     [],
        "json":     [],
        "cookie":   extract_from_cookies(cookies or ""),
        "headers":  [],
        "graphql":  [],
        "common":   [],
    }

    # Body params
    if body:
        body_params = extract_from_body(body, content_type)
        if "json" in content_type.lower():
            all_params["json"] = body_params
        else:
            all_params["form"] = body_params

    # Header injection points
    if check_headers:
        all_params["headers"] = [
            {"name": h, "value": "127.0.0.1", "location": "header", "method": "HEADER"}
            for h in INJECTABLE_HEADERS
        ]

    # Probe common parameters (optional — sends requests)
    if probe_common and url:
        found_common = _probe_common_params(url, cookies, verbose)
        all_params["common"] = found_common

    # Detect GraphQL
    try:
        resp = request(url, method=method, cookies=cookies)
        if detect_graphql(url, resp.get("body", "")):
            all_params["graphql"] = suggest_graphql_injections(url)
            if verbose:
                print(f"  {Y}[!] GraphQL endpoint detected — using GQL injection templates{RST}")
    except Exception:
        pass

    total = sum(len(v) for v in all_params.values())

    if verbose:
        print(f"\n  {C}[PARAM DISCOVERY]{RST} Found {total} injection points:")
        for source, params in all_params.items():
            if params:
                names = [p["name"] for p in params[:6]]
                more  = f" +{len(params)-6} more" if len(params) > 6 else ""
                print(f"    {G}{source:<10}{RST}: {', '.join(names)}{DIM}{more}{RST}")
        print()

    return all_params


def _probe_common_params(url: str, cookies: str, verbose: bool) -> list:
    """
    Probe common parameter names by adding them to the URL.
    If response differs from baseline → parameter exists.
    """
    from .core import compare_responses
    found = []

    baseline = request(url, cookies=cookies)

    for param in COMMON_PARAMS[:20]:  # limit probing
        test_resp = request(url, params={param: "1"}, cookies=cookies)
        diff = compare_responses(baseline, test_resp)

        if diff["similarity"] < 0.90 or test_resp["status"] != baseline["status"]:
            found.append({
                "name": param, "value": "1",
                "location": "common_probe", "method": "GET"
            })

    return found


def flatten_all(discovered: dict) -> list:
    """Flatten all discovered params into a single list for scanning."""
    result = []
    for source, params in discovered.items():
        result.extend(params)
    # Deduplicate by name
    seen = set()
    unique = []
    for p in result:
        if p["name"] not in seen:
            seen.add(p["name"])
            unique.append(p)
    return unique
