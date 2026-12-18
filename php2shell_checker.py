#!/usr/bin/env python3
"""
PHP2Shell & PHP December 2026 Security Audit Script
====================================================

Checks whether a PHP installation is vulnerable to:

  1. PHP2Shell (CVE-2026-109618 & CVE-2026-109619) — unauthenticated RCE
     disclosed October 21, 2026, CVSS 9.2.
  2. The 15 CVEs fixed in the December 17, 2026 release, including 5 critical
     (CVE-2026-151070, CVE-2026-128988, CVE-2026-150630, CVE-2026-151113,
     CVE-2026-150691).

Usage:
  Remote check (probe a URL for PHP version via HTTP headers):
    python3 php2shell_checker.py --url https://example.com

  Local check (inspect the PHP binary on this machine):
    python3 php2shell_checker.py --local

  Local check with a specific php binary path:
    python3 php2shell_checker.py --local --php-bin /usr/sbin/php-fpm8.3

  Check a known version string directly:
    python3 php2shell_checker.py --version 8.4.26

  JSON output (for CI/CD pipelines):
    python3 php2shell_checker.py --local --json

Sources:
  - https://www.aikido.dev/blog/critical-vulnerabilities-in-php-php2shell
  - https://www.aikido.dev/blog/php-security-release-17-december-2026
  - https://www.php.net/archive/2026.php

Author : Security audit helper — share with your DevOps team.
License: MIT
Date   : 2026-12-18
"""

import argparse
import json
import re
import subprocess
import sys
import urllib.request
import urllib.error
import ssl

# ---------------------------------------------------------------------------
# Version constants — sourced from the Aikido blog and php.net advisories.
# ---------------------------------------------------------------------------

# PHP2Shell fix (October 21, 2026): the MINIMUM version in each branch that
# patches CVE-2026-109618 and CVE-2026-109619.
PHP2SHELL_FIXED = {
    (8, 5): (8, 5, 12),
    (8, 4): (8, 4, 27),
    (8, 3): (8, 3, 36),
    (8, 2): (8, 2, 35),
}

# December 17, 2026 release: the latest stable version in each active branch,
# which includes the PHP2Shell fix PLUS 15 additional security fixes.
DECEMBER_2026_STABLE = {
    (8, 6): (8, 6, 1),
    (8, 5): (8, 5, 14),
    (8, 4): (8, 4, 29),
    (8, 3): (8, 3, 38),
    (8, 2): (8, 2, 37),
}

# Branches that are end-of-life and receive NO upstream security fixes.
EOL_BRANCHES = [
    "8.1", "8.0",
    "7.4", "7.3", "7.2", "7.1", "7.0",
    "5.6", "5.5", "5.4", "5.3", "5.2", "5.1", "5.0",
]

# Key CVEs this script checks against.
PHP2SHELL_CVES = ["CVE-2026-109618", "CVE-2026-109619"]
DECEMBER_CRITICAL_CVES = [
    "CVE-2026-151070",  # MySQLnd SQL injection via gb18030
    "CVE-2026-128988",  # Shell escaping bypass (GBK/Big5/Shift_JIS)
    "CVE-2026-150630",  # mod_php memory corruption
    "CVE-2026-151113",  # mod_php use-after-free
    "CVE-2026-150691",  # OPcache JIT memory corruption
]

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def parse_version(version_str: str) -> tuple | None:
    """Extract (major, minor, patch) from a version string like '8.4.26'."""
    m = re.search(r'(\d+)\.(\d+)\.(\d+)', version_str)
    if m:
        return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return None


def version_str(t: tuple) -> str:
    return f"{t[0]}.{t[1]}.{t[2]}"


def classify_version(ver: tuple) -> dict:
    """
    Classify a parsed PHP version tuple and return a findings dict.

    Possible statuses:
      CRITICAL   — vulnerable to PHP2Shell (unauthenticated RCE)
      WARNING    — PHP2Shell patched, but missing December 2026 security fixes
      OK         — running the December 17 stable release (or newer)
      EOL        — branch receives no upstream security fixes at all
      UNKNOWN    — branch not recognized
    """
    major, minor, patch = ver
    branch = (major, minor)
    branch_str = f"{major}.{minor}"
    result = {
        "version": version_str(ver),
        "branch": branch_str,
        "status": "UNKNOWN",
        "php2shell_vulnerable": False,
        "december_2026_patched": False,
        "eol": False,
        "detail": "",
        "action": "",
        "cves_exposed": [],
    }

    # Check if the branch is EOL.
    if branch_str in EOL_BRANCHES:
        result["status"] = "EOL"
        result["eol"] = True
        result["php2shell_vulnerable"] = True
        result["detail"] = (
            f"PHP {branch_str} is end-of-life. No upstream fix exists for "
            f"PHP2Shell or the December 2026 CVEs."
        )
        result["action"] = (
            f"URGENT: Upgrade to a supported PHP branch (8.3+). "
            f"PHP {branch_str} receives no security patches from php.net."
        )
        result["cves_exposed"] = PHP2SHELL_CVES + DECEMBER_CRITICAL_CVES
        return result

    # Check PHP2Shell status within supported branches.
    php2shell_fix = PHP2SHELL_FIXED.get(branch)
    dec_stable = DECEMBER_2026_STABLE.get(branch)

    # Branch 8.6 was released after PHP2Shell was fixed, so it was never
    # affected.  Handle it (and any future branch without a PHP2Shell entry)
    # before the comparison that needs php2shell_fix to be non-None.
    if php2shell_fix is None:
        if dec_stable is not None:
            # Known branch with no PHP2Shell exposure (e.g. 8.6).
            if ver >= dec_stable:
                result["status"] = "OK"
                result["december_2026_patched"] = True
                result["detail"] = (
                    f"PHP {version_str(dec_stable)} is the latest stable release "
                    f"(December 17, 2026). PHP2Shell was fixed before the "
                    f"{branch_str} branch existed."
                )
                result["action"] = "No action needed. Keep monitoring php.net for future releases."
            else:
                result["status"] = "WARNING"
                result["detail"] = (
                    f"PHP {version_str(ver)} is missing the December 17, 2026 "
                    f"security fixes (15 CVEs, 5 critical). PHP2Shell is not "
                    f"applicable to {branch_str}."
                )
                result["action"] = f"Upgrade to PHP {version_str(dec_stable)}."
                result["cves_exposed"] = DECEMBER_CRITICAL_CVES
            return result

        # Completely unknown branch.
        result["detail"] = f"Unrecognized PHP branch {branch_str}."
        result["action"] = "Verify this branch manually against php.net advisories."
        return result

    # Is it vulnerable to PHP2Shell?
    if ver < php2shell_fix:
        result["status"] = "CRITICAL"
        result["php2shell_vulnerable"] = True
        result["detail"] = (
            f"VULNERABLE to PHP2Shell (CVE-2026-109618 & CVE-2026-109619). "
            f"Unauthenticated remote code execution. "
            f"Exploitation was observed in the wild as of October 2026. "
            f"First fix in this branch: {version_str(php2shell_fix)}. "
            f"Latest stable: {version_str(dec_stable)}."
        )
        result["action"] = (
            f"URGENT: Upgrade to PHP {version_str(dec_stable)} immediately. "
            f"Until patched, set session.upload_progress.enabled=0 in php.ini "
            f"and restart all PHP workers."
        )
        result["cves_exposed"] = PHP2SHELL_CVES + DECEMBER_CRITICAL_CVES
        return result

    # PHP2Shell is patched. Is it on the December stable?
    if dec_stable and ver < dec_stable:
        result["status"] = "WARNING"
        result["php2shell_vulnerable"] = False
        result["detail"] = (
            f"PHP2Shell is patched, but this version is missing the "
            f"December 17, 2026 security release ({version_str(dec_stable)}), "
            f"which fixes 15 additional CVEs including 5 critical."
        )
        result["action"] = (
            f"Upgrade to PHP {version_str(dec_stable)}. "
            f"Critical CVEs include MySQLnd SQL injection (CVE-2026-151070), "
            f"shell escaping bypass (CVE-2026-128988), and mod_php memory "
            f"corruption (CVE-2026-150630, CVE-2026-151113)."
        )
        result["cves_exposed"] = DECEMBER_CRITICAL_CVES
        return result

    # On or above the December stable.
    result["status"] = "OK"
    result["december_2026_patched"] = True
    result["detail"] = (
        f"Running the December 17, 2026 stable release (or newer). "
        f"PHP2Shell and all 15 December CVEs are patched."
    )
    result["action"] = "No action needed. Keep monitoring php.net for future releases."
    return result


# ---------------------------------------------------------------------------
# Detection methods
# ---------------------------------------------------------------------------

def detect_version_local(php_bin: str = "php") -> str | None:
    """Run `php -v` and extract the version."""
    try:
        proc = subprocess.run(
            [php_bin, "-v"],
            capture_output=True, text=True, timeout=10,
        )
        output = proc.stdout + proc.stderr
        m = re.search(r'PHP\s+(\d+\.\d+\.\d+)', output)
        if m:
            return m.group(1)
    except FileNotFoundError:
        pass
    except subprocess.TimeoutExpired:
        pass
    return None


def detect_version_remote(url: str) -> dict:
    """
    Probe a URL for PHP version information via HTTP headers.

    Checks:
      - X-Powered-By header (e.g. "PHP/8.4.26")
      - Server header (sometimes includes PHP version)

    Returns a dict with 'version' (str or None) and 'headers' (dict of
    relevant headers found).
    """
    result = {"version": None, "headers": {}, "error": None}

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    ctx = ssl.create_default_context()
    req = urllib.request.Request(url, method="HEAD")
    req.add_header("User-Agent", "PHP-Security-Checker/1.0")

    try:
        with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
            headers = resp.headers

            xpb = headers.get("X-Powered-By", "")
            server = headers.get("Server", "")

            if xpb:
                result["headers"]["X-Powered-By"] = xpb
            if server:
                result["headers"]["Server"] = server

            # Try X-Powered-By first.
            if xpb:
                m = re.search(r'PHP/(\d+\.\d+\.\d+)', xpb)
                if m:
                    result["version"] = m.group(1)
                    return result

            # Try Server header.
            if server:
                m = re.search(r'PHP/(\d+\.\d+\.\d+)', server)
                if m:
                    result["version"] = m.group(1)
                    return result

    except urllib.error.HTTPError as e:
        # Even error responses can leak headers.
        xpb = e.headers.get("X-Powered-By", "") if e.headers else ""
        server = e.headers.get("Server", "") if e.headers else ""
        if xpb:
            result["headers"]["X-Powered-By"] = xpb
            m = re.search(r'PHP/(\d+\.\d+\.\d+)', xpb)
            if m:
                result["version"] = m.group(1)
                return result
        if server:
            result["headers"]["Server"] = server
            m = re.search(r'PHP/(\d+\.\d+\.\d+)', server)
            if m:
                result["version"] = m.group(1)
                return result
        result["error"] = f"HTTP {e.code}: {e.reason}"
    except urllib.error.URLError as e:
        result["error"] = str(e.reason)
    except Exception as e:
        result["error"] = str(e)

    # Second attempt: GET request (some servers only send X-Powered-By on GET).
    if result["version"] is None and result["error"] is None:
        try:
            req2 = urllib.request.Request(url, method="GET")
            req2.add_header("User-Agent", "PHP-Security-Checker/1.0")
            with urllib.request.urlopen(req2, timeout=15, context=ctx) as resp:
                xpb = resp.headers.get("X-Powered-By", "")
                if xpb:
                    result["headers"]["X-Powered-By"] = xpb
                    m = re.search(r'PHP/(\d+\.\d+\.\d+)', xpb)
                    if m:
                        result["version"] = m.group(1)
        except Exception:
            pass

    return result


def check_local_ini_mitigations(php_bin: str = "php") -> dict:
    """Check php.ini settings relevant to PHP2Shell mitigations."""
    mitigations = {
        "session.upload_progress.enabled": None,
        "memory_limit": None,
        "post_max_size": None,
        "expose_php": None,
    }
    for key in mitigations:
        try:
            proc = subprocess.run(
                [php_bin, "-r", f"echo ini_get('{key}');"],
                capture_output=True, text=True, timeout=10,
            )
            val = proc.stdout.strip()
            if val:
                mitigations[key] = val
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass
    return mitigations


# ---------------------------------------------------------------------------
# Output formatting
# ---------------------------------------------------------------------------

STATUS_COLORS = {
    "CRITICAL": "\033[1;91m",  # Bold red
    "EOL":      "\033[1;91m",  # Bold red
    "WARNING":  "\033[1;93m",  # Bold yellow
    "OK":       "\033[1;92m",  # Bold green
    "UNKNOWN":  "\033[1;90m",  # Bold gray
}
RESET = "\033[0m"
BOLD = "\033[1m"


def print_banner():
    print(f"""
{BOLD}==========================================================
  PHP2Shell & December 2026 Security Audit
  CVE-2026-109618 | CVE-2026-109619 | +15 December CVEs
=========================================================={RESET}
  Source : aikido.dev/blog/php-security-release-17-december-2026
  Date   : 2026-12-18
""")


def print_result(findings: dict, mitigations: dict | None = None):
    status = findings["status"]
    color = STATUS_COLORS.get(status, "")

    print(f"  {BOLD}PHP Version :{RESET} {findings['version']}")
    print(f"  {BOLD}Branch      :{RESET} {findings['branch']}")
    print(f"  {BOLD}Status      :{RESET} {color}[{status}]{RESET}")
    print()
    print(f"  {findings['detail']}")
    print()

    if findings["cves_exposed"]:
        print(f"  {BOLD}Exposed CVEs:{RESET}")
        for cve in findings["cves_exposed"]:
            label = ""
            if cve in PHP2SHELL_CVES:
                label = " (PHP2Shell — unauthenticated RCE)"
            elif cve == "CVE-2026-151070":
                label = " (MySQLnd SQL injection via gb18030)"
            elif cve == "CVE-2026-128988":
                label = " (shell escaping bypass — GBK/Big5/Shift_JIS)"
            elif cve == "CVE-2026-150630":
                label = " (mod_php memory corruption)"
            elif cve == "CVE-2026-151113":
                label = " (mod_php use-after-free)"
            elif cve == "CVE-2026-150691":
                label = " (OPcache JIT memory corruption)"
            print(f"    - {cve}{label}")
        print()

    print(f"  {BOLD}Recommended Action:{RESET}")
    print(f"  {findings['action']}")
    print()

    if mitigations:
        print(f"  {BOLD}PHP INI Mitigations Check:{RESET}")
        sup = mitigations.get("session.upload_progress.enabled")
        if sup is not None:
            if sup in ("1", "On", "on", "true"):
                print(f"    session.upload_progress.enabled = {sup}  "
                      f"{STATUS_COLORS['WARNING']}[RISK]{RESET} "
                      f"— disable this (set to 0) to reduce PHP2Shell attack surface")
            else:
                print(f"    session.upload_progress.enabled = {sup}  "
                      f"{STATUS_COLORS['OK']}[GOOD]{RESET}")

        ep = mitigations.get("expose_php")
        if ep is not None:
            if ep in ("1", "On", "on", "true"):
                print(f"    expose_php = {ep}  "
                      f"{STATUS_COLORS['WARNING']}[INFO]{RESET} "
                      f"— leaks PHP version in HTTP headers; set to Off")
            else:
                print(f"    expose_php = {ep}  "
                      f"{STATUS_COLORS['OK']}[GOOD]{RESET}")

        ml = mitigations.get("memory_limit")
        if ml is not None:
            print(f"    memory_limit = {ml}")

        pms = mitigations.get("post_max_size")
        if pms is not None:
            print(f"    post_max_size = {pms}")
        print()

    # Fixed-version reference table.
    print(f"  {BOLD}Reference — December 17, 2026 stable releases:{RESET}")
    print(f"    {'Branch':<10} {'PHP2Shell Fix':<18} {'Dec 17 Stable':<18}")
    print(f"    {'------':<10} {'-------------':<18} {'-------------':<18}")
    for branch_key in sorted(DECEMBER_2026_STABLE.keys()):
        b = f"{branch_key[0]}.{branch_key[1]}"
        p2s = PHP2SHELL_FIXED.get(branch_key)
        p2s_str = version_str(p2s) if p2s else "N/A (post-fix)"
        dec_str = version_str(DECEMBER_2026_STABLE[branch_key])
        print(f"    {b:<10} {p2s_str:<18} {dec_str:<18}")
    print(f"    {'8.1-':<10} {'No fix':<18} {'No fix (EOL)':<18}")
    print()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Check PHP installations for PHP2Shell (CVE-2026-109618/9) "
                    "and December 2026 security vulnerabilities.",
        epilog="Examples:\n"
               "  python3 php2shell_checker.py --url https://example.com\n"
               "  python3 php2shell_checker.py --local\n"
               "  python3 php2shell_checker.py --local --php-bin /usr/sbin/php-fpm8.3\n"
               "  python3 php2shell_checker.py --version 8.4.26\n"
               "  python3 php2shell_checker.py --local --json\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--url", help="URL to probe for PHP version via HTTP headers")
    group.add_argument("--local", action="store_true",
                       help="Check the local PHP installation")
    group.add_argument("--version", help="Check a specific PHP version string (e.g. 8.4.26)")
    parser.add_argument("--php-bin", default="php",
                        help="Path to the PHP binary (default: php)")
    parser.add_argument("--json", action="store_true",
                        help="Output results as JSON (for CI/CD)")
    args = parser.parse_args()

    if not args.json:
        print_banner()

    version_string = None
    detection_method = None
    remote_info = None
    mitigations = None

    if args.version:
        version_string = args.version
        detection_method = "direct-input"

    elif args.local:
        if not args.json:
            print(f"  Checking local PHP binary: {args.php_bin}")
            print()
        version_string = detect_version_local(args.php_bin)
        detection_method = "local-cli"
        if version_string:
            mitigations = check_local_ini_mitigations(args.php_bin)

    elif args.url:
        if not args.json:
            print(f"  Probing: {args.url}")
            print()
        remote_info = detect_version_remote(args.url)
        version_string = remote_info["version"]
        detection_method = "http-headers"

    # Could not determine version.
    if version_string is None:
        if args.json:
            output = {
                "status": "UNDETERMINED",
                "version": None,
                "detection_method": detection_method,
                "detail": "",
                "error": None,
            }
            if remote_info:
                output["headers"] = remote_info["headers"]
                output["error"] = remote_info.get("error")
                if not remote_info["headers"]:
                    output["detail"] = (
                        "No PHP version found in HTTP headers. The server may "
                        "have expose_php=Off, or may not be running PHP."
                    )
                else:
                    output["detail"] = (
                        "PHP headers detected but no version number found. "
                        "The server is likely running PHP with expose_php=Off."
                    )
            elif args.local:
                output["detail"] = (
                    f"Could not run '{args.php_bin} -v'. PHP may not be "
                    f"installed, or the binary is at a different path."
                )
            json.dump(output, sys.stdout, indent=2)
            print()
            sys.exit(2)

        # Human-readable output for undetermined version.
        if remote_info:
            if remote_info.get("error"):
                print(f"  {STATUS_COLORS['WARNING']}Connection error:{RESET} "
                      f"{remote_info['error']}")
                print()
            if remote_info["headers"]:
                print(f"  {BOLD}Headers found:{RESET}")
                for k, v in remote_info["headers"].items():
                    print(f"    {k}: {v}")
                print()
                print(f"  PHP headers detected but {BOLD}no version number{RESET} found.")
                print(f"  The server likely has {BOLD}expose_php=Off{RESET}, which hides")
                print(f"  the version from HTTP headers.")
            else:
                print(f"  No PHP version information found in HTTP headers.")
                print(f"  The server may not be running PHP, or has expose_php=Off.")
            print()
            print(f"  {BOLD}Next steps:{RESET}")
            print(f"    - Run this script with --local on the server itself")
            print(f"    - Check: php -v")
            print(f"    - Check: php-fpm -v")
            print(f"    - Review the PHP version in your deployment manifests")
        elif args.local:
            print(f"  {STATUS_COLORS['WARNING']}Could not detect PHP version.{RESET}")
            print(f"  '{args.php_bin} -v' failed. PHP may not be installed,")
            print(f"  or try --php-bin /path/to/php-fpm")
        print()
        sys.exit(2)

    # Parse and classify.
    ver = parse_version(version_string)
    if ver is None:
        msg = f"Could not parse version from: {version_string}"
        if args.json:
            json.dump({"status": "ERROR", "detail": msg}, sys.stdout, indent=2)
            print()
        else:
            print(f"  {STATUS_COLORS['CRITICAL']}ERROR:{RESET} {msg}")
        sys.exit(2)

    findings = classify_version(ver)
    findings["detection_method"] = detection_method

    if args.json:
        if remote_info:
            findings["headers"] = remote_info["headers"]
        if mitigations:
            findings["mitigations"] = mitigations
        json.dump(findings, sys.stdout, indent=2)
        print()
    else:
        if remote_info and remote_info["headers"]:
            print(f"  {BOLD}Headers:{RESET}")
            for k, v in remote_info["headers"].items():
                print(f"    {k}: {v}")
            print()
        print_result(findings, mitigations)

    # Exit code: 0 = OK, 1 = vulnerable/warning, 2 = undetermined/error.
    if findings["status"] in ("CRITICAL", "EOL"):
        sys.exit(1)
    elif findings["status"] == "WARNING":
        sys.exit(1)
    else:
        sys.exit(0)


if __name__ == "__main__":
    main()
