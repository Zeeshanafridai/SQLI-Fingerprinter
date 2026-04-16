"""
SQLi Fingerprinter — Main Orchestrator
----------------------------------------
Coordinates all detection techniques intelligently:

  1. Param discovery (all sources)
  2. WAF detection
  3. Baseline measurement
  4. Technique selection (error → union → boolean → time → OOB)
  5. DB fingerprinting
  6. Data extraction
  7. Privilege escalation checks
  8. Reporting

Design philosophy:
  - Every parameter, every technique
  - WAF-aware from the start
  - Confirms before extracting
  - Minimizes false positives
  - Goes as deep as possible autonomously
"""

import time
from .core import request, R, G, Y, C, DIM, BOLD, RST, M
from .param_discovery import discover_all, flatten_all
from .waf import detector as waf_detector
from .tamper.engine import get_chain_for_waf
from .techniques import error_based, boolean_blind, time_based, union_based, oob


TECHNIQUE_ORDER = [
    "error_based",
    "union_based",
    "boolean_blind",
    "time_based",
    "oob",
]


def _get_baseline(url: str, method: str, cookies: str) -> dict:
    """Get stable baseline response."""
    return request(url, method=method, cookies=cookies)


def scan_parameter(url: str, param: dict, baseline: dict,
                    method: str, cookies: str,
                    waf_result: dict, options: dict) -> dict:
    """
    Run all techniques against a single parameter.
    Returns finding dict.
    """
    param_name = param["name"]
    param_loc  = param.get("location", "url")
    waf_name   = waf_result.get("final", {}).get("name")
    tamper     = waf_result.get("final", {}).get("present", False) or options.get("tamper", False)
    db_hint    = options.get("db_hint")
    collab     = options.get("collab")
    delay      = options.get("delay", 5)
    techniques = options.get("techniques", TECHNIQUE_ORDER)

    finding = {
        "param":        param_name,
        "location":     param_loc,
        "url":          url,
        "method":       method,
        "vulnerable":   False,
        "technique":    None,
        "db_engine":    None,
        "extracted":    {},
        "waf":          waf_name,
        "tamper_used":  tamper,
        "sub_results":  {},
    }

    # Skip certain header params for error-based (too noisy)
    skip_error_for = {"User-Agent", "Cookie"} if param_loc == "header" else set()

    confirmed_db = db_hint

    for tech_name in techniques:

        if tech_name == "error_based" and param_name in skip_error_for:
            continue

        result = {}

        if tech_name == "error_based":
            result = error_based.run(
                url, param_name, baseline,
                method=method, cookies=cookies,
                waf_name=waf_name, tamper=tamper,
                verbose=options.get("verbose", True)
            )

        elif tech_name == "union_based":
            result = union_based.run(
                url, param_name, baseline,
                method=method, cookies=cookies,
                db_hint=confirmed_db, waf_name=waf_name,
                tamper=tamper,
                verbose=options.get("verbose", True)
            )

        elif tech_name == "boolean_blind":
            result = boolean_blind.run(
                url, param_name, baseline,
                method=method, cookies=cookies,
                db_hint=confirmed_db, waf_name=waf_name,
                tamper=tamper,
                extract=options.get("extract", True),
                verbose=options.get("verbose", True)
            )

        elif tech_name == "time_based":
            result = time_based.run(
                url, param_name, baseline,
                method=method, cookies=cookies,
                db_hint=confirmed_db, waf_name=waf_name,
                tamper=tamper,
                extract=options.get("extract", True),
                delay=delay,
                verbose=options.get("verbose", True)
            )

        elif tech_name == "oob":
            if collab:
                result = oob.run(
                    url, param_name, baseline,
                    collab_domain=collab,
                    method=method, cookies=cookies,
                    db_hint=confirmed_db, waf_name=waf_name,
                    tamper=tamper,
                    verbose=options.get("verbose", True)
                )

        finding["sub_results"][tech_name] = result

        if result.get("vulnerable"):
            finding["vulnerable"]  = True
            finding["technique"]   = tech_name
            finding["db_engine"]   = result.get("db_engine") or confirmed_db
            finding["extracted"].update(result.get("extracted_data", {}))
            confirmed_db = finding["db_engine"]  # use for subsequent techniques

            # Keep going for more data unless in fast mode
            if options.get("fast", False):
                break

    return finding


def scan(url: str, method: str = "GET",
          cookies: str = None, headers: dict = None,
          body: str = None, content_type: str = "",
          params: list = None, db_hint: str = None,
          collab: str = None, techniques: list = None,
          tamper: bool = False, check_headers: bool = False,
          delay: int = 5, fast: bool = False,
          extract: bool = True, threads: int = 1,
          verbose: bool = True) -> dict:
    """
    Full SQLi scan against a URL.

    Args:
        url:           Target URL
        method:        HTTP method
        cookies:       Session cookies
        headers:       Custom request headers
        body:          POST body string
        content_type:  POST content type
        params:        Override auto-discovered params
        db_hint:       Known DB type (skip fingerprinting)
        collab:        OOB collaborator domain
        techniques:    List of technique names to use
        tamper:        Force tamper/bypass mode
        check_headers: Also test HTTP headers as injection points
        delay:         Time-based delay in seconds
        fast:          Stop after first confirmed finding per param
        extract:       Run data extraction after confirmation
        threads:       Parallel param scanning (experimental)
        verbose:       Print progress

    Returns:
        Full scan results dict
    """
    scan_results = {
        "url":         url,
        "method":      method,
        "start_time":  time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "waf":         {},
        "params_found": 0,
        "findings":    [],
        "total_requests": 0,
        "db_fingerprint": None,
        "extracted_data": {},
    }

    if verbose:
        print(f"\n{R}{BOLD}{'═'*60}{RST}")
        print(f"{R}{BOLD}  SQLi FINGERPRINTER — Deep Scan{RST}")
        print(f"{R}{BOLD}{'═'*60}{RST}")
        print(f"  {C}Target{RST} : {url}")
        print(f"  {C}Method{RST} : {method}")
        print(f"  {C}Cookies{RST}: {'Yes' if cookies else 'No'}")
        if collab:
            print(f"  {C}OOB{RST}    : {collab}")
        print()

    # Step 1: WAF detection
    if verbose:
        print(f"{Y}[STEP 1] WAF Detection{RST}")

    # Use first param for WAF probing
    probe_param = "id"
    if "?" in url:
        probe_param = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        probe_param = list(probe_param.keys())[0] if probe_param else "id"
    elif params:
        probe_param = params[0]["name"] if params else "id"

    waf_result = waf_detector.probe(url, probe_param, cookies=cookies,
                                     method=method, verbose=verbose)
    scan_results["waf"] = waf_result

    # Step 2: Parameter discovery
    if verbose:
        print(f"\n{Y}[STEP 2] Parameter Discovery{RST}")

    if params:
        all_params = params
    else:
        discovered = discover_all(
            url, method=method, body=body,
            content_type=content_type, cookies=cookies,
            check_headers=check_headers, verbose=verbose
        )
        all_params = flatten_all(discovered)

    scan_results["params_found"] = len(all_params)

    if not all_params:
        if verbose:
            print(f"  {Y}[!] No parameters found. Try providing --param manually{RST}")
        return scan_results

    # Step 3: Baseline
    if verbose:
        print(f"\n{Y}[STEP 3] Baseline Measurement{RST}")

    baseline = _get_baseline(url, method, cookies)

    if verbose:
        print(f"  Status: {baseline['status']} | "
              f"Length: {baseline['body_length']} | "
              f"Time: {baseline['elapsed']}s")
        if baseline.get("server"):
            print(f"  Server: {baseline['server']}")
        if baseline.get("x_powered_by"):
            print(f"  X-Powered-By: {baseline['x_powered_by']}")

    # Step 4: Scan each parameter
    options = {
        "db_hint":    db_hint,
        "collab":     collab,
        "tamper":     tamper,
        "delay":      delay,
        "fast":       fast,
        "extract":    extract,
        "verbose":    verbose,
        "techniques": techniques or TECHNIQUE_ORDER,
    }

    if verbose:
        print(f"\n{Y}[STEP 4] Scanning {len(all_params)} Parameters{RST}\n")

    for i, param in enumerate(all_params, 1):
        if verbose:
            loc = param.get("location", "url")
            print(f"{DIM}{'─'*50}{RST}")
            print(f"  {B}[{i}/{len(all_params)}]{RST} "
                  f"Param: {Y}{param['name']}{RST} "
                  f"({loc})")

        finding = scan_parameter(
            url, param, baseline, method, cookies,
            waf_result, options
        )

        if finding["vulnerable"]:
            scan_results["findings"].append(finding)
            scan_results["extracted_data"].update(finding.get("extracted", {}))
            if not scan_results["db_fingerprint"] and finding.get("db_engine"):
                scan_results["db_fingerprint"] = finding["db_engine"]

    # Final summary
    if verbose:
        _print_summary(scan_results)

    return scan_results


def _print_summary(results: dict):
    findings = results["findings"]
    print(f"\n{R}{BOLD}{'═'*60}{RST}")
    print(f"{R}{BOLD}  SCAN COMPLETE{RST}")
    print(f"{R}{BOLD}{'═'*60}{RST}\n")

    if not findings:
        print(f"  {DIM}No SQLi vulnerabilities found.{RST}\n")
        print(f"  {Y}Tips:{RST}")
        print(f"  {DIM}  • Try with authenticated session: --cookies{RST}")
        print(f"  {DIM}  • Enable header injection: --headers{RST}")
        print(f"  {DIM}  • Try POST body: --method POST --body 'id=1&name=test'{RST}")
        print(f"  {DIM}  • Force tamper: --tamper{RST}")
        return

    print(f"  {R}{BOLD}[!!!] {len(findings)} INJECTABLE PARAMETER(S) FOUND{RST}\n")

    for i, f in enumerate(findings, 1):
        print(f"  {R}[{i}]{RST} {Y}{f['param']}{RST} ({f['location']})")
        print(f"       Technique : {f['technique']}")
        print(f"       DB Engine : {f.get('db_engine') or 'Unknown'}")
        print(f"       WAF       : {f.get('waf') or 'None detected'}")
        print(f"       Tampered  : {f.get('tamper_used', False)}")

        if f.get("extracted"):
            print(f"       {G}Extracted Data:{RST}")
            for k, v in f["extracted"].items():
                if v:
                    print(f"         {k:<16}: {v}")
        print()

    # Global extracted data
    if results.get("extracted_data"):
        print(f"  {G}{BOLD}DATABASE INTELLIGENCE:{RST}")
        for k, v in results["extracted_data"].items():
            if v:
                print(f"    {k:<18}: {G}{v}{RST}")


import urllib.parse  # needed for probe_param extraction
