# PHP2Shell Security Checker

A standalone audit script that checks whether a PHP installation is vulnerable to **PHP2Shell** (CVE-2026-109618 & CVE-2026-109619) and the **15 CVEs fixed in the December 17, 2026 PHP security release**.

No external dependencies — runs on Python 3.8+.

---

## Background

### What is PHP2Shell?

PHP2Shell is a pair of unauthenticated remote code execution vulnerabilities in PHP's core request handling, disclosed on **October 21, 2026** (CVSS 9.2). An attacker can trigger them **before any application code runs**, meaning sound application code does not protect a vulnerable server.

| CVE | Description |
|---|---|
| **CVE-2026-109618** | Out-of-memory corruption during request setup. If an OOM error interrupts PHP while setting up request data, cleanup treats invalid data as valid, leading to RCE. |
| **CVE-2026-109619** | Stale global state reuse. PHP keeps request-owned internal state alive after its memory is freed. A later request on the same worker can use that stale state. Session upload progress (enabled by default) is a confirmed trigger. |

Every PHP SAPI that serves web requests is in scope: **PHP-FPM**, **Apache mod_php**, **php-cgi**, **FrankenPHP**, and **LiteSpeed**.

Exploitation was **observed in the wild** as of October 2026 (reported by Cloudflare).

### December 17, 2026 Release

PHP released **8.6.1, 8.5.14, 8.4.29, 8.3.38, and 8.2.37** on December 17, 2026, fixing 15 security issues including 5 critical. These releases include the original PHP2Shell patches plus additional hardening.

| CVE | CVSS | Component | Description |
|---|---|---|---|
| CVE-2026-151070 | 9.3 | MySQLnd | String escaping bypass with gb18030 charset → SQL injection |
| CVE-2026-128988 | 9.2 | Standard | Shell escaping bypass with GBK/GB18030/Big5/Shift_JIS → command injection |
| CVE-2026-150630 | 9.2 | Apache | Memory corruption after an included script is aborted (mod_php only) |
| CVE-2026-151113 | 9.2 | Apache | Use-after-free during internal redirects (mod_php only) |
| CVE-2026-150691 | 9.2 | OPcache | JIT memory corruption after process termination during compilation |

**Sources:**
- https://www.aikido.dev/blog/critical-vulnerabilities-in-php-php2shell
- https://www.aikido.dev/blog/php-security-release-17-december-2026
- https://www.php.net/archive/2026.php

---

## Version Matrix

| Branch | PHP2Shell Fix (Oct 21) | Dec 17 Stable | Branch Status |
|---|---|---|---|
| 8.6 | N/A (released after fix) | `8.6.1` | Active |
| 8.5 | `8.5.12` | `8.5.14` | Active |
| 8.4 | `8.4.27` | `8.4.29` | Active |
| 8.3 | `8.3.36` | `8.3.38` | Active |
| 8.2 | `8.2.35` | `8.2.37` | EOL Dec 31, 2026 |
| 8.1 and older | No fix | No fix | End of life |

---

## Installation

```bash
git clone https://github.com/Abin-Sec/PHP2Shell-Security-Checker.git
cd php2shell-checker
```

No `pip install` needed. The script uses only the Python standard library.

---

## Usage

### Check a remote URL

Probes HTTP response headers (`X-Powered-By`, `Server`) for the PHP version:

```bash
python3 php2shell_checker.py --url https://example.com
```

> **Note:** Many production servers set `expose_php=Off`, which hides the version from HTTP headers. If the script cannot detect a version remotely, run it with `--local` on the server instead.

### Check the local PHP installation

Runs `php -v` and also inspects `php.ini` settings relevant to PHP2Shell mitigations:

```bash
python3 php2shell_checker.py --local
```

### Check a specific PHP binary

Useful when multiple PHP versions are installed, or to check PHP-FPM separately from the CLI binary:

```bash
python3 php2shell_checker.py --local --php-bin /usr/sbin/php-fpm8.3
```

### Check a known version string

Skip detection and classify a version directly:

```bash
python3 php2shell_checker.py --version 8.4.26
```

### JSON output (for CI/CD)

Append `--json` to any mode for machine-readable output:

```bash
python3 php2shell_checker.py --local --json
```

---

## Output Classification

The script classifies the detected PHP version into one of four statuses:

| Status | Meaning | Exit Code |
|---|---|---|
| **CRITICAL** | Vulnerable to PHP2Shell — unauthenticated RCE | `1` |
| **EOL** | Branch receives no upstream security fixes (8.1 and older) | `1` |
| **WARNING** | PHP2Shell is patched, but missing the December 17, 2026 security fixes | `1` |
| **OK** | Running the December 17, 2026 stable release or newer | `0` |

Exit code `2` means the version could not be determined.

---

## Examples

### CRITICAL — PHP2Shell vulnerable

```
$ python3 php2shell_checker.py --version 8.4.26

==========================================================
  PHP2Shell & December 2026 Security Audit
  CVE-2026-109618 | CVE-2026-109619 | +15 December CVEs
==========================================================

  PHP Version : 8.4.26
  Branch      : 8.4
  Status      : [CRITICAL]

  VULNERABLE to PHP2Shell (CVE-2026-109618 & CVE-2026-109619).
  Unauthenticated remote code execution.
  Exploitation was observed in the wild as of October 2026.
  First fix in this branch: 8.4.27. Latest stable: 8.4.29.

  Exposed CVEs:
    - CVE-2026-109618 (PHP2Shell — unauthenticated RCE)
    - CVE-2026-109619 (PHP2Shell — unauthenticated RCE)
    - CVE-2026-151070 (MySQLnd SQL injection via gb18030)
    - CVE-2026-128988 (shell escaping bypass — GBK/Big5/Shift_JIS)
    - CVE-2026-150630 (mod_php memory corruption)
    - CVE-2026-151113 (mod_php use-after-free)
    - CVE-2026-150691 (OPcache JIT memory corruption)

  Recommended Action:
  URGENT: Upgrade to PHP 8.4.29 immediately. Until patched, set
  session.upload_progress.enabled=0 in php.ini and restart all PHP workers.
```

### WARNING — patched but outdated

```
$ python3 php2shell_checker.py --version 8.4.27 --json
{
  "version": "8.4.27",
  "branch": "8.4",
  "status": "WARNING",
  "php2shell_vulnerable": false,
  "december_2026_patched": false,
  "eol": false,
  "detail": "PHP2Shell is patched, but this version is missing the December 17, 2026 security release (8.4.29), which fixes 15 additional CVEs including 5 critical.",
  "action": "Upgrade to PHP 8.4.29.",
  "cves_exposed": [
    "CVE-2026-151070",
    "CVE-2026-128988",
    "CVE-2026-150630",
    "CVE-2026-151113",
    "CVE-2026-150691"
  ],
  "detection_method": "direct-input"
}
```

### OK — fully patched

```
$ python3 php2shell_checker.py --version 8.4.29

  PHP Version : 8.4.29
  Branch      : 8.4
  Status      : [OK]

  Running the December 17, 2026 stable release (or newer).
  PHP2Shell and all 15 December CVEs are patched.

  Recommended Action:
  No action needed. Keep monitoring php.net for future releases.
```

---

## CI/CD Integration

Use the exit code in a pipeline gate:

```yaml
# GitHub Actions example
- name: PHP Security Audit
  run: |
    python3 php2shell_checker.py --local --json > php_audit.json
    python3 php2shell_checker.py --local
```

```bash
# Shell script gate
python3 php2shell_checker.py --local --json > /tmp/php_audit.json
if [ $? -ne 0 ]; then
  echo "FAIL: PHP version is vulnerable or outdated"
  exit 1
fi
```

---

## Interim Mitigations

If you cannot patch immediately, these steps reduce exposure but **do not make the installation safe**:

1. Set `session.upload_progress.enabled=0` in `php.ini` and restart all PHP workers
2. Set `memory_limit` via `php_admin_value` and enforce a low `post_max_size` (8M without uploads, 32M with)
3. Enforce request size, field count, and header limits at the reverse proxy
4. On PHP 8.5, set `fatal_error_backtraces=0`
5. Block `multipart/form-data` POSTs at the proxy if the application does not use file uploads
6. Set `expose_php=Off` to stop leaking the PHP version in HTTP headers

---

## Compromise Indicators

If you suspect a server was exploited before patching, look for:

- Unusual multipart requests followed by memory-limit errors or repeated HTTP 500s
- Oversized or malformed `PHPSESSID` cookies
- Web shells or unexpected files in web-accessible directories
- New admin users or modified PHP files
- Unexpected child processes from PHP or the web server
- Odd outbound connections from the server

**If compromise is suspected:** rotate database credentials and API keys the PHP process could read.

---

## After Patching

- **Restart PHP-FPM workers** — a running process keeps the old binary in memory
- **Rebuild container images** that bundle PHP — patching only the running container leaves the image exposed
- **Verify the serving runtime**, not just the CLI: `php -v` shows the CLI binary, which can differ from the FPM pool or Apache module
- Even after upgrading, disable emulated prepares in PDO (`PDO::ATTR_EMULATE_PREPARES => false`) and set the charset in the DSN, not via `SET NAMES`

---

## Limitations

- **Remote detection depends on `expose_php`**: if the server hides its PHP version from HTTP headers, the `--url` mode cannot determine the version. Run the script locally on the server instead.
- **CLI vs. serving binary**: `php -v` reports the CLI binary. The PHP-FPM or mod_php version may differ. Use `--php-bin` to check each binary individually.
- **Vendor/distro packages**: some distributions backport security fixes without changing the upstream version number. Check your distro's changelog if the version looks old but you believe it was patched:
  ```bash
  # Debian/Ubuntu
  apt changelog php8.3 | grep -E "CVE-2026-109618|CVE-2026-109619"

  # RHEL/CentOS
  rpm -q php --changelog | grep -E "CVE-2026-109618|CVE-2026-109619"
  ```

---

## License

MIT
