# Sentinel — Automated Pentest Scanner

> A modular, pipeline-driven security assessment toolkit. A C core engine orchestrates
> subdomain enumeration, vulnerability scanning, Python-based XSS analysis, SQL injection
> detection, headless browser verification, and pre-built exploit modules for Nginx and
> Lighttpd. All traffic can be routed through a self-managed Tor proxy pool.
> Designed for **authorized** penetration testing engagements.

![C](https://img.shields.io/badge/language-C-blue) ![Python](https://img.shields.io/badge/language-Python-yellow) ![License](https://img.shields.io/badge/license-MIT-green)

---

## Table of Contents

- [Architecture](#architecture)
- [Subdomain Enumeration (`-sub` mode)](#subdomain-enumeration--sub-mode)
- [Full Scan Pipeline (`-scan` mode)](#full-scan-pipeline--scan-mode)
- [Proxy Infrastructure](#proxy-infrastructure)
- [XSS Analysis Engine](#xss-analysis-engine)
- [GhostQuery — Injection Detection](#ghostquery--injection-detection)
- [DeepBlue — Exploit Modules](#deepblue--exploit-modules)
- [Chrome — Headless Browser Verification](#chrome--headless-browser-verification)
- [Glassworm — Module Analysis Engine](#glassworm--module-analysis-engine)
- [DarkShield — Custom Proxy Lists](#darkshield--custom-proxy-lists)
- [CLI Reference](#cli-reference)
- [Setup & Update Scripts](#setup--update-scripts)
- [CI/CD Pipeline](#cicd-pipeline)
- [Quick Start](#quick-start)
- [License](#license)
- [Disclaimer](#disclaimer)

---

## Architecture

```
Sentinel/
│
├── src/                                    # C core engine
│   ├── main.c                              # Entry point, CLI argument parsing, mode dispatch
│   ├── global.h                            # Shared global state struct, configuration
│   │
│   ├── scan/                               # Subdomain enumeration & vulnerability scanning
│   ├── prox/                               # Tor proxy pool management (burn/rotate, health checks)
│   ├── util/                               # libcurl wrapper, file I/O, string helpers
│   ├── chrome/                             # Headless Chromium XSS verification (CDP)
│   ├── deepblue/                           # Exploit module dispatcher, CVE routing
│   ├── ghostquery/                         # Injection analysis engine (gq.c)
│   └── glassworm/                          # Module analysis engine
│       ├── dvr/                            # DVR firmware analysis routines
│       ├── file/                           # File format analysis helpers
│       └── http/                           # HTTP traffic analysis helpers
│
├── xss/                                    # XSS analysis module (Python)
│   ├── main.py                             # JS route extraction, gobuster wrapper, dalfox/XSStrike runner
│   ├── xss.py                              # Parametric XSS payload generator
│   └── xss.json                            # Tag × event × function × encoding definitions
│
├── deepblue/                               # Exploit module scripts & metadata
│   ├── model.dvr                           # Module registry / DVR index
│   ├── module.json                         # CVE metadata: versions, CVSS, config requirements, usage
│   ├── modules/
│   │   ├── lighttpd/                       # CVE-2014-2323/2324, CVE-2018-19052, CVE-2019-11072, CVE-2022-30780
│   │   └── nginx/                          # CVE-2013-2028, CVE-2023-44487, CVE-2026-42945/
│   └── tools/
│       └── scanner.py                      # Auxiliary port/service scanner
│
├── ghostquery/                             # Injection detection payloads (Python)
│   ├── params.txt                          # Web parameter name list for fuzzing
│   ├── sql/sql.json                        # SQLi payloads (time-based, error-based, union, blind, OOB)
│   └── xss/                                # Standalone XSS scanner + curated custom payloads
│
├── glassworm/                              # Glassworm model definitions & tests
│
├── darkshield/proxy/custom/proxy.txt       # SOCKS4/5 + HTTP custom proxy list
│
├── vulns/                                  # Vulnerability research notes & references
│
├── .github/workflows/                      # GitHub Actions CI/CD (build + test stages)
├── Makefile                                # Build system
├── setup.sh                                # One-shot environment setup
├── update.sh                               # Update site-scan pipeline & tooling
├── notes.md                                # Working notes
├── LICENSE                                 # MIT license
└── README.md
```

---

## Subdomain Enumeration (`-sub` mode)

Discovers subdomains using a combination of passive and active techniques, then validates
live hosts and checks for subdomain takeover.

### Passive Sources

| Tool | Purpose |
| --- | --- |
| **Subfinder** | Aggregates from 30+ sources (crt.sh, DNSDumpster, Shodan, AlienVault, etc.) |
| **Assetfinder** | OSINT-based subdomain discovery |
| **WaybackURLs** | Extracts historical URLs from the Wayback Machine |
| **Gau** (GetAllUrls) | Fetches URLs from AlienVault, Wayback, CommonCrawl, URLScan |

### Active Enumeration

| Tool | Purpose |
| --- | --- |
| **Gobuster (DNS)** | DNS subdomain brute-force using SecLists top 5000 |
| **Gobuster (dir)** | Directory/file brute-force on discovered hosts |

### Subdomain Takeover Detection

| Tool | Purpose |
| --- | --- |
| **Subjack** | Checks for dangling DNS/CNAME records pointing to unclaimed cloud services |
| **Subzy** | Passive takeover detection with high accuracy |

### Health Validation

| Tool | Purpose |
| --- | --- |
| **Httpx** | Probes all discovered subdomains — filters live hosts, captures status codes, titles, tech stack |

### Anonymity

All enumeration traffic routes through the **Tor proxy pool** (configurable instance count,
default 3). Each proxy instance is health-checked before use and burned/rotated on
detection of HTTP 429/503 responses.

---

## Full Scan Pipeline (`-scan` mode)

Orchestrates a complete vulnerability assessment pipeline across all discovered live subdomains.

```
Phase 0: Tor Proxy Pool
  └─ Start N Tor instances (configurable)
  └─ Health-check ports
  └─ Enable auto burn/rotate

Phase 1: Subdomain Discovery
  └─ Subfinder (passive)
  └─ Assetfinder (passive)
  └─ WaybackURLs + Gau (historical)
  └─ Gobuster DNS (active brute-force)
  └─ Aggregate + deduplicate

Phase 2: Vulnerability Scanning
  └─ Nuclei — template-based scanning (thousands of CVE templates)
  └─ Nikto — web server scanner (misconfigurations, outdated software, dangerous files)

Phase 3: WordPress Audit (conditional)
  └─ WPScan — enumerate plugins/themes/users, vulnerable versions, weak passwords

Phase 4: XSS Scanning
  └─ Dalfox — DOM/reflected/stored XSS detection
  └─ XSStrike — context-aware XSS scanner with WAF bypass
  └─ Custom parametric payloads from xss.json

Phase 5: Internal Analysis
  └─ Severity filtering
  └─ Deduplication
  └─ Vulnerability report generation
```

A single URL can be scanned directly (bypassing subdomain discovery) with `--scan-url <url>`.

---

## Proxy Infrastructure

### Tor Proxy Pool

- **Multi-instance** — spawns N Tor instances (default 3, configurable at runtime)
- **Auto burn/rotate** — monitors for HTTP 429 (rate-limited) and 503 (unavailable); automatically kills and replaces burned proxies
- **Health monitoring** — periodic TCP port connectivity checks before routing traffic
- **Proxychains integration** — all external tools (subfinder, nuclei, dalfox, etc.) transparently proxied through the pool

### DarkShield Custom Proxies

Alternative proxy list support via `darkshield/proxy/custom/proxy.txt`. One proxy per line:

```
socks5://127.0.0.1:9050
http://proxy.example.com:8080
socks5://user:pass@proxy.example.com:1080
```

Used as fallback or primary when Tor is unavailable or undesirable.

---

## XSS Analysis Engine

Located in `xss/` with a companion C integration in `src/` and headless verification via
the Chrome module.

### Parametric Payload Generator (`xss.py` + `xss.json`)

Generates unique, deduplicated XSS payloads from a cross-product definition:

- **Tags (15)**: `img`, `svg`, `script`, `iframe`, `a`, `form`, `object`, `embed`, `body`, `input`, `video`, `audio`, `marquee`, ...
- **Events (50+)**: standard handlers (`onload`, `onerror`, `onclick`, ...), extended
  pointer/touch/drag/clipboard events, media events, document events, SVG events, and
  animation/transition events
- **Functions**: `alert(1)`, `confirm(2)`, `prompt(3)`
- **Encodings**: raw, decimal/hex HTML entities, single/double URL-encoding,
  Base64 `eval(atob())`, JS hex/unicode escapes, mixed case, tab/newline/null-byte injection

**Output**: ~1,200+ unique, deduplicated payloads with no duplicates across encoding variants.

### Pipeline Integration

The `xss/main.py` script:

1. Extracts JavaScript routes from the target via gobuster/wayback
2. Feeds routes to dalfox and XSStrike for automated scanning
3. Runs the custom parametric payload generator against discovered parameters
4. Routes all traffic through the Tor proxy pool

---

## GhostQuery — Injection Detection

A dual-module detection engine targeting SQL injection and cross-site scripting, with a
C-powered high-performance fuzzer (`src/ghostquery/gq.c`) and Python-based advanced analysis.

### SQL Injection Detection (`ghostquery/sql/`)

| Technique | Description |
| --- | --- |
| **Error-based** | Triggers SQL errors to extract DBMS info (MySQL `extractvalue`, PostgreSQL `cast`, MSSQL `convert`) |
| **Time-based blind** | Conditional time delays for blind inference (`SLEEP(5)`, `PG_SLEEP(5)`, `WAITFOR DELAY`) |
| **Boolean-based blind** | True/false condition responses for blind enumeration |
| **UNION-based** | Column count detection + data extraction via UNION SELECT |
| **Stacked queries** | Multi-statement execution |
| **Out-of-band** | DNS/HTTP exfiltration via `LOAD_FILE`, `xp_cmdshell`, `UTL_HTTP` |

**Database targets**: MySQL, MariaDB, PostgreSQL, MSSQL, Oracle, SQLite

**C integration** (`src/ghostquery/gq.c`):

- High-speed parameter fuzzing engine
- Automatic payload-class rotation on false negatives
- Response time analysis for time-based blind detection
- Pattern matching for error-based DBMS fingerprinting
- Tor proxy pool integration

### XSS Detection (`ghostquery/xss/`)

Standalone XSS scanner complementing the main `xss/` module:

- **`main.py`** — route discovery (gobuster), payload delivery, response analysis
- **`xss.py`** — alternative payload generator with a different encoding emphasis
- **`xss.json`** — tag/event/function definitions tuned for GhostQuery's approach
- **`custom.txt`** — hand-curated payloads for edge cases and WAF bypass

### Parameter Fuzzing (`params.txt`)

Pre-loaded with common web parameters for injection point discovery:
`q`, `s`, `search`, `query`, `id`, `page`, `name`, `user`, `pass`, `email`, `url`,
`redirect`, `next`, `file`, `dir`, `cmd`, `exec`, `debug`, `test`, `view`, `action`,
`do`, `ajax`, `callback`, `jsonp`, `format`, `type`, `sort`, `order`, `limit`, `offset`,
`filter`, `lang`, `theme`

---

## DeepBlue — Exploit Modules

A registry-driven exploit framework with pre-built, ready-to-use scripts organized by
target service.

### Module Registry

- **`deepblue/model.dvr`** — master registry indexing all available modules
- **`deepblue/module.json`** — structured metadata including:
  - Affected service & version ranges
  - CVE identifier & CVSS score
  - Vulnerability type (RCE, traversal, DoS, SQLi)
  - Required configuration/modules
  - Usage examples
  - Mitigation/remediation guidance

### Lighttpd Exploits

| CVE | Type | Affected Versions | Required Config | Script |
| --- | --- | --- | --- | --- |
| **CVE-2014-2323** | SQLi → RCE | < 1.4.35 | `mod_mysql_vhost` enabled | `CVE-2014-2323.sh` |
| **CVE-2014-2324** | Directory Traversal | < 1.4.35 | `mod_evhost` or `mod_simple_vhost` | `CVE-2014-2324.sh` |
| **CVE-2018-19052** | Path Traversal | 1.4.40–1.4.50 | `mod_dirlisting` enabled | `CVE-2018-19052.sh` |
| **CVE-2019-11072** | Denial of Service | 1.4.0–1.4.53 | Default | `CVE-2019-11072.py` |
| **CVE-2022-30780** | Denial of Service | < 1.4.56 | Default | `CVE-2022-30780.py` |

**Example** — CVE-2014-2323 (SQL Injection to RCE via `mod_mysql_vhost`, writes a PHP
backdoor via `SELECT ... INTO OUTFILE`):

```shell
./CVE-2014-2323.sh -u http://target.com -p /path/to/writeable
```

**Example** — CVE-2018-19052 (URL-encoded path traversal via `mod_dirlisting`, `..%2f`):

```shell
./CVE-2018-19052.sh -u http://target.com:80 -d /etc
```

### Nginx Exploits

| CVE | Type | Affected Versions | Required Config | CVSS | Script(s) |
| --- | --- | --- | --- | --- | --- |
| **CVE-2013-2028** | Remote Code Execution | 1.3.9–1.4.0 | `ngx_http_rewrite_module` enabled | 7.5 | `CVE-2013-2028.sh` |
| **CVE-2023-44487** | Denial of Service (HTTP/2 Rapid Reset) | 1.0.0–1.25.x | `http2` enabled | 7.5 | `CVE-2023-44487.py` |
| **CVE-2026-42945** | Remote Code Execution (NGINX Rift) | 0.6.27–1.30.0 | Rewrite with unnamed PCRE captures + `?` | 9.2 (CVSS 4.0) | `CVE-2026-42945/helper.py` + `htb.py` |

**CVE-2026-42945 — NGINX Rift (Heap Buffer Overflow RCE)**

- **Vector**: two-pass script engine in the rewrite module computes an undersized buffer
  when `?` appears in the replacement string alongside unnamed PCRE captures (`$1`, `$2`).
  The length pass sees `is_args=0`, the copy pass sees `is_args=1`, causing a heap overflow
  during URI escape expansion.
- **Phases**:
  1. **Recon** (`helper.py --target <IP> --all`) — vulnerability check, config pattern
     identification, heap feng shui via POST body sprays
  2. **Exploit** (`htb.py --target <IP> --cmd "id"`) — triggers the overflow and redirects
     the `ngx_pool_t` cleanup pointer to invoke `system()`
- **Active in the wild**: confirmed May 18, 2026
- **Mitigation**: upgrade to Nginx 1.30.1+ / NGINX Plus R36 P4; replace unnamed captures
  with named captures; ensure ASLR is enabled

```shell
# Check vulnerability
python3 CVE-2026-42945/helper.py --target 10.0.0.1 --all

# Exploit
python3 CVE-2026-42945/htb.py --target 10.0.0.1 --cmd "id"
```

---

## Chrome — Headless Browser Verification

Located in `src/chrome/`, this module provides browser-based confirmation of XSS payload
execution.

### Capabilities

- Launches headless Chromium via CDP (Chrome DevTools Protocol)
- Injects XSS payloads into target pages
- Listens for `alert()`, `confirm()`, and `prompt()` JavaScript dialogs
- Captures full-page screenshots after injection
- Detects DOM mutations caused by payload execution
- Reports execution success/failure with evidence

### Configuration

Requires `chromium` or `google-chrome` installed. Configurable via environment variables:

| Variable | Default | Description |
| --- | --- | --- |
| `CHROME_BIN` | `/usr/bin/chromium` | Path to Chromium executable |
| `CHROME_HEADLESS` | `true` | Force headless mode |
| `CHROME_TIMEOUT` | `15` | Page load timeout (seconds) |

---

## Glassworm — Module Analysis Engine

Located in `src/glassworm/` with sub-modules for multi-purpose analysis.

| Module | Purpose |
| --- | --- |
| `dvr/` | DVR firmware analysis — inspects firmware images for hardcoded credentials, backdoors, and vulnerable configurations |
| `file/` | File format analysis — signature detection, magic byte parsing, entropy analysis |
| `http/` | HTTP traffic analysis — request/response inspection, header analysis, cookie auditing |

### Testing

```shell
./sentinel example.com test_dvr --test-dvr glassworm/hello.ml
```

---

## DarkShield — Custom Proxy Lists

Provides alternative proxy infrastructure when Tor is not suitable.

- Proxies are loaded at startup when the Tor pool is unavailable
- Each proxy is health-checked before routing; failed proxies are removed from the pool
- Supports SOCKS4, SOCKS5, and HTTP/S proxies
- Used as fallback or primary depending on runtime configuration

---

## CLI Reference

### Global Syntax

```shell
./sentinel <target_domain> <engagement_name> [mode] [options]
```

### Modes

| Flag | Description |
| --- | --- |
| `-sub` | Subdomain enumeration only |
| `-scan` | Full scan pipeline |
| `--scan-url <url>` | Scan a specific URL (bypasses subdomain discovery) |
| `--test-dvr <file>` | Test a DVR analysis file (Glassworm) |

### Example Commands

```shell
# Subdomain enumeration
./sentinel example.com engagement1 -sub

# Full scan pipeline against a domain
./sentinel example.com full_audit -scan

# Scan a specific URL
./sentinel example.com url_scan --scan-url https://target.com/

# XSS testing at specific difficulty levels (DVWA-style targets)
./sentinel thegod.pythonanywhere.com xss_low --scan-url https://thegod.pythonanywhere.com/vulnerabilities/xss_r/low
./sentinel thegod.pythonanywhere.com xss_medium --scan-url https://thegod.pythonanywhere.com/vulnerabilities/xss_r/medium
./sentinel thegod.pythonanywhere.com xss_high --scan-url https://thegod.pythonanywhere.com/vulnerabilities/xss_r/high
./sentinel thegod.pythonanywhere.com xss_impossible --scan-url https://thegod.pythonanywhere.com/vulnerabilities/xss_r/impossible

# DVR analysis
./sentinel example.com dvr_test --test-dvr glassworm/hello.ml
```

### Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `GO_VERSION` | `1.24.2` | Go toolchain version |
| `GOBIN` | `/usr/local/bin` | Go binary install path |
| `SECLISTS` | `/usr/share/seclists` | SecLists base path |
| `TOR_COUNT` | `3` | Number of Tor instances in proxy pool |
| `CHROME_BIN` | `/usr/bin/chromium` | Chromium executable path |
| `CHROME_TIMEOUT` | `15` | Page load timeout (seconds) |

---

## Setup & Update Scripts

- **`setup.sh`** — installs system dependencies, Go tooling, WPScan, XSStrike, and SecLists,
  then builds the binary. Recommended for fresh environments.
- **`update.sh`** — refreshes the site-scan pipeline tooling and wordlists.

```shell
chmod +x setup.sh update.sh
./setup.sh
```

---

## CI/CD Pipeline

`.github/workflows/` defines two stages:

### Build Stage

1. Configures Debian repositories with `non-free` components
2. Installs system dependencies: `gcc`, `libcurl4-openssl-dev`, `make`, `tor`, `python3`, `chromium`, `ruby`, `nikto`, `proxychains4`
3. Downloads and installs Go 1.24.2
4. Installs Go tools: `subfinder`, `assetfinder`, `httpx`, `nuclei`, `dalfox`, `subzy`, `subjack`
5. Installs Ruby gem: `wpscan`
6. Clones XSStrike to `/opt/XSStrike` and installs Python dependencies in a virtual environment
7. Downloads SecLists (DNS subdomains top 5000, web content common.txt)
8. Builds the C binary: `make clean all`
9. Verifies binary and all dependency tools are present

### Test Stage

Runs the compiled binary against test targets:

```shell
./sentinel example.com test_sub -sub
./sentinel thegod.pythonanywhere.com test_scan_url --scan-url https://thegod.pythonanywhere.com/
./sentinel thegod.pythonanywhere.com test_xss_low --scan-url https://thegod.pythonanywhere.com/vulnerabilities/xss_r/low
./sentinel thegod.pythonanywhere.com test_xss_medium --scan-url https://thegod.pythonanywhere.com/vulnerabilities/xss_r/medium
./sentinel thegod.pythonanywhere.com test_xss_high --scan-url https://thegod.pythonanywhere.com/vulnerabilities/xss_r/high
./sentinel thegod.pythonanywhere.com test_xss_impossible --scan-url https://thegod.pythonanywhere.com/vulnerabilities/xss_r/impossible
./sentinel example.com test_dvr --test-dvr glassworm/hello.ml
```

The test stage uses `allow_failure: true` to prevent pipeline blocking on expected test
target fluctuations.

---

## Quick Start

### Prerequisites

```shell
# System dependencies
apt install -y gcc libcurl4-openssl-dev make tor pkg-config python3 python3-pip chromium

# Go (required for Go-based tooling)
curl -fsSL https://dl.google.com/go/go1.24.2.linux-amd64.tar.gz | tar -C /usr/local -xz
export PATH=$PATH:/usr/local/go/bin
```

### Build

```shell
git clone https://github.com/redline1736/Sentinel.git
cd Sentinel
make clean all
```

Or run the automated setup:

```shell
./setup.sh
```

### Verify Build

```shell
./sentinel --help
```

### Basic Usage

```shell
# Enumerate subdomains
./sentinel example.com my_engagement -sub

# Full vulnerability scan
./sentinel example.com pentest_2026 -scan

# Test a specific URL
./sentinel example.com quick_test --scan-url https://target.com/

# Run an exploit module standalone
cd deepblue/modules/lighttpd
./CVE-2018-19052.sh -u http://target.com -d /etc
```

### Full CI Environment Setup

For a complete environment matching CI:

```shell
# Install all Go tools
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/tomnomnom/assetfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/hahwul/dalfox/v2@latest
go install github.com/PentestPad/subzy@latest
go install github.com/haccer/subjack@latest

# Install WPScan
gem install wpscan

# Install XSStrike
git clone https://github.com/s0md3v/XSStrike /opt/XSStrike
python3 -m venv /opt/xsenv
/opt/xsenv/bin/pip install -r /opt/XSStrike/requirements.txt

# Download SecLists
mkdir -p /usr/share/seclists/Discovery/{DNS,Web-Content}
curl -fsSL "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-5000.txt" \
  -o /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt
curl -fsSL "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt" \
  -o /usr/share/seclists/Discovery/Web-Content/common.txt
```

---

## License

MIT — see [LICENSE](LICENSE).

## Disclaimer

Sentinel is a security assessment tool designed for authorized penetration testing
engagements. Users are responsible for complying with all applicable laws and obtaining
explicit written authorization before testing any target systems. The developers assume
no liability for misuse or damage caused by this tool.