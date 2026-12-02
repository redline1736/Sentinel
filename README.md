# Sentinel — Automated Pentest Scanner

> A modular, pipeline-driven security assessment toolkit. A C core engine
> (with an optional SDL3 GUI) orchestrates subdomain enumeration, URL/site
> scanning, XSS / SQLi / CSRF / XXE / open-redirect detection, headless
> Chromium verification, and pre-built exploit modules for Nginx and Lighttpd.
> Traffic can be routed through a Tor proxy pool, live 'elite' public proxies,
> or a custom proxy list. Designed for **authorized** penetration testing.

![C](https://img.shields.io/badge/language-C-blue) ![Python](https://img.shields.io/badge/language-Python-yellow) ![License](https://img.shields.io/badge/license-MIT-green)

---

## Table of Contents

- [Architecture](#architecture)
- [CLI Reference](#cli-reference)
- [GUI Mode](#gui-mode)
- [Proxy Infrastructure](#proxy-infrastructure)
- [Subdomain Enumeration (`-sub`)](#subdomain-enumeration--sub)
- [Scan Modes](#scan-modes)
- [GhostQuery — Injection & Redirect Detection](#ghostquery--injection--redirect-detection)
- [Chrome — Headless Browser Verification](#chrome--headless-browser-verification)
- [DeepBlue — Exploit Modules](#deepblue--exploit-modules)
- [Atlas — Subdomain Engine](#atlas--subdomain-engine)
- [DarkShield — Custom Proxy Lists](#darkshield--custom-proxy-lists)
- [Glassworm — CSRF / XXE Engine](#glassworm--csrf--xxe-engine)
- [Vulns — Deliberately Vulnerable Test Apps](#vulns--deliberately-vulnerable-test-apps)
- [Build & Installation](#build--installation)
- [CI/CD Pipeline](#cicd-pipeline)
- [License](#license)
- [Disclaimer](#disclaimer)

---

## Architecture

```
Sentinel/
│
├── src/                                    # C core engine
│   ├── main.c                              # Entry point, CLI parsing, mode dispatch, GUI launcher
│   ├── global.h                            # Shared global state struct, configuration
│   │
│   ├── scan/scan.c                         # Scan pipeline orchestration & analysis
│   ├── atlas/sub.c                         # Subdomain enumeration engine
│   ├── prox/prox.c                         # Proxy pool management (Tor / elite / custom),
│   │                                       #   burn/rotate, health checks
│   ├── http/http.c                         # HTTP client layer (libcurl)
│   ├── headers/hdr.c                       # HTTP header analysis helpers
│   ├── recon/info.c                        # Target reconnaissance helpers
│   ├── util/util.c                         # libcurl wrapper, file I/O, string helpers
│   ├── chrome/chrome.c                     # Headless Chromium XSS verification (CDP)
│   ├── deepblue/deepblue.c                 # Exploit module dispatcher, CVE routing
│   ├── gui/ui.c                            # SDL3 GUI (scan launcher with live log view)
│   │
│   ├── ghostquery/                         # Injection analysis engines
│   │   ├── gq.c                            # Parameter fuzzing orchestrator
│   │   ├── sql/sql.c                       # SQL injection detection
│   │   ├── xss/xss.c                       # XSS payload engine
│   │   └── openredirect/oprt.c             # Open redirect detection
│   │
│   └── glassworm/                          # Vulnerability-specific engines
│       ├── gw.c                            # Glassworm entry point / dispatch
│       ├── csrf/csrf.c                     # CSRF detection
│       └── xxe/xxe.c                       # XXE detection
│
├── deepblue/                               # Exploit module scripts & metadata
│   ├── module.dvr                          # Master module registry
│   ├── module.json                         # CVE metadata: versions, CVSS, config requirements, usage
│   └── modules/
│       ├── lighttpd/
│       │   ├── CVE-2014-2323.sh            # SQLi → RCE via mod_mysql_vhost
│       │   ├── CVE-2014-2324.sh            # Directory traversal via mod_evhost
│       │   ├── CVE-2018-19052.sh           # Path traversal via mod_dirlisting
│       │   ├── CVE-2019-11072.py           # DoS via burl_normalize underflow
│       │   └── CVE-2022-30780.py           # DoS via excessive URL length
│       └── nginx/
│           ├── CVE-2013-2028.sh            # Stack overflow RCE in rewrite module
│           ├── CVE-2023-44487.py           # HTTP/2 rapid reset DoS
│           └── CVE-2026-42945/
│               └── helper.py               # NGINX Rift — recon, vuln check, heap feng shui
│
├── ghostquery/                             # Injection detection payloads & tools (Python)
│   ├── params.txt                          # Web parameter name list for fuzzing
│   ├── sql/sql.json                        # SQLi payload definitions
│   ├── xss/
│   │   ├── main.py                         # XSS scanner runner (route discovery + delivery)
│   │   ├── xss.py                          # Multi-encoding payload generator
│   │   ├── custom.txt                      # Curated XSS payload list (WAF bypass / edge cases)
│   │   └── new.txt                         # Additional payload set
│   └── openredirect/payloads.txt           # Open redirect payload list
│
├── glassworm/                              # Detection payload assets
│   ├── XXE/                                # XXE request/exfil XML templates
│   ├── graphql/                            # GraphQL introspection payloads
│   └── ssrf/payloads.txt                   # SSRF payload list
│
├── atlas/sig.txt                           # Signature/wordlist data for the Atlas engine
│
├── darkshield/proxy/custom/proxy.txt       # Custom proxy list (one [proto://]host:port per line)
│
├── vulns/                                  # Deliberately vulnerable Flask test applications
│   ├── app.py                              # Main vulnerable web app (XSS/SQLi/etc. test pages)
│   ├── xss.py                              # Standalone XSS test app
│   ├── test.py                             # Test runner
│   ├── csrf/                               # CSRF test app (app.py, attacker.py, templates/)
│   └── ssrf/low/                           # SSRF (low severity) test app with SQLite DB
│
├── .github/workflows/blank.yml             # GitHub Actions CI (build + test)
├── Makefile                                # Build system (SDL3, libcurl, cjson)
├── setup.sh                                # One-shot environment setup
├── update.sh                               # Site-scan pipeline update script
├── notes.md                                # Working notes
├── LICENSE                                 # MIT license
└── README.md
```

---

## CLI Reference

### Syntax

```shell
./sentinel <outdir> <mode> <target> [flags]
```

Every invocation writes its results into `<outdir>` (created automatically).

### Modes

| Mode | Target | Description |
| --- | --- | --- |
| `-sub` | `<domain>` | Subdomain enumeration only |
| `--full-scan` | `<domain>` | Full scan pipeline against a domain |
| `--fast-scan` | `<domain>` | Quick site scan (skips the full pipeline) |
| `--scan-url` | `<url>` | Full pipeline against a single URL |
| `--scan-site` | `<url>` | Site scan of a single URL |
| `--xss-only` | `<url>` | XSS detection only |
| `--csrf-only` | `<url>` | CSRF detection only |
| `--xxe-only` | `<url>` | XXE detection only |
| `--url` | `<url>` | Alias of `--scan-url` |
| `--gobuster` | `<dir>` | Gobuster-result ingestion (not yet wired to the scan engine) |

### Flags

| Flag | Description |
| --- | --- |
| `--tor` | Route all traffic through a pool of local Tor SOCKS5 instances |
| `--elite` | Use live ProxyScrape 'elite' public proxies |
| `--proxy <file>` | Use a custom list of `[proto://]host:port` proxies |
| `--no-proxy` | Force direct connections (default) |
| `--xss-no` | Disable XSS scanning |
| `--deepblue` | Run the DeepBlue exploit phase after the scan |
| `--no-ui` | Headless mode: scan and exit without opening the GUI. Must appear **after** the mode argument (matched in `argv[4..]` only) |

### Examples

```shell
# Subdomain enumeration through Tor
./sentinel output -sub example.com --tor

# Full scan of a single URL
./sentinel output --scan-url https://example.com/login.php?u=1 --tor

# XSS-only scan, headless
./sentinel output --xss-only https://example.com/login.php?u=1 --no-ui

# Full domain scan with exploit phase
./sentinel output --full-scan example.com --deepblue --no-ui

# CSRF / XXE checks
./sentinel output --csrf-only https://example.com/profile
./sentinel output --xxe-only  https://example.com/parse-xml
```

---

## GUI Mode

When invoked **without** `--no-ui`, Sentinel opens a built-in **SDL3** window:

- The GUI is prefilled with the `outdir`, target, and scan type from the CLI arguments
- The scan auto-starts on launch and runs as a forked child process (`sentinel ... --no-ui`)
- Scan logs are streamed live into the window (line-buffered)
- The window stays open after each scan

```shell
# Opens the GUI prefilled and starts scanning immediately
./sentinel output --scan-url https://example.com/login.php?u=1

# Same scan, but headless (no window)
./sentinel output --scan-url https://example.com/login.php?u=1 --no-ui
```

---

## Proxy Infrastructure

Three proxy backends, selectable per run:

| Flag | Backend | Behavior |
| --- | --- | --- |
| `--tor` | Tor pool | Spawns multiple local Tor SOCKS5 instances with health checks and automatic burn/rotate on HTTP 429/503 |
| `--elite` | ProxyScrape elite | Fetches a live list of 'elite' anonymity public proxies |
| `--proxy <file>` | Custom list | Loads `darkshield/proxy/custom/proxy.txt`-style lists |
| `--no-proxy` | Direct | Default — no proxying |

### DarkShield Custom Proxy Lists

One proxy per line in the list file:

```
socks5://127.0.0.1:9050
http://proxy.example.com:8080
socks5://user:pass@proxy.example.com:1080
```

- Proxies are health-checked before routing; failed proxies are removed from the pool
- Supports SOCKS4, SOCKS5, and HTTP/S proxies

---

## Subdomain Enumeration (`-sub`)

Discovers subdomains via passive and active techniques, validates live hosts,
and checks for subdomain takeover.

| Tool | Technique | Purpose |
| --- | --- | --- |
| **Subfinder** | Passive | Aggregates from 30+ OSINT sources |
| **Assetfinder** | Passive | OSINT-based subdomain discovery |
| **WaybackURLs / Gau** | Passive | Historical URLs from Wayback, CommonCrawl, URLScan |
| **Gobuster (DNS)** | Active | DNS brute-force using SecLists |
| **Gobuster (dir)** | Active | Directory/file brute-force on discovered hosts |
| **Subjack / Subzy** | Validation | Subdomain takeover detection |
| **Httpx** | Validation | Live-host probing, status codes, titles, tech stack |

The C-side `src/atlas/sub.c` engine orchestrates enumeration, aggregation,
and deduplication; `atlas/sig.txt` holds supporting signature data.

---

## Scan Modes

| Mode | Scope | What runs |
| --- | --- | --- |
| `--full-scan` | Domain | Subdomain discovery → live-host validation → vulnerability scanning (Nuclei, Nikto), WPScan for WordPress → XSS / SQLi / CSRF / XXE / open-redirect checks → report |
| `--fast-scan` | Domain | Reduced site scan (skips the full pipeline) |
| `--scan-url` / `--url` | Single URL | Full analysis of one URL; the target host is seeded into `<outdir>/live.txt` |
| `--scan-site` | Single URL | Site-scan variant (urlscan + sitescan phases) |
| `--xss-only`, `--csrf-only`, `--xxe-only` | Single URL | Individual vulnerability engines |

External tooling used by the pipeline includes **Nuclei**, **Nikto**, **WPScan**,
**Dalfox**, **XSStrike**, and the Chrome headless verifier. All external traffic
respects the selected proxy mode.

---

## GhostQuery — Injection & Redirect Detection

A dual-engine detection stack: a C-powered high-performance engine under
`src/ghostquery/` with Python payload assets under `ghostquery/`.

### SQL Injection (`src/ghostquery/sql/sql.c` + `ghostquery/sql/sql.json`)

Techniques: error-based, time-based blind, boolean-based blind, UNION-based,
stacked queries, and out-of-band exfiltration — targeting MySQL, MariaDB,
PostgreSQL, MSSQL, Oracle, and SQLite.

### XSS (`src/ghostquery/xss/xss.c` + `ghostquery/xss/`)

- C engine generates and injects multi-encoding payloads (raw, HTML entities,
  single/double URL-encoding, Base64 `eval(atob())`, JS hex/unicode escapes,
  mixed case, null-byte/tab/newline injection)
- `ghostquery/xss/main.py` handles route discovery (gobuster), payload delivery,
  and response analysis
- `custom.txt` + `new.txt` hold curated payloads for WAF bypass and edge cases

### Open Redirect (`src/ghostquery/openredirect/oprt.c` + `ghostquery/openredirect/payloads.txt`)

Detects open redirect vulnerabilities in URL parameters using the payload list
in `ghostquery/openredirect/payloads.txt`.

### Parameter Fuzzing (`ghostquery/params.txt`)

Pre-loaded with common web parameters for injection point discovery:
`q`, `search`, `id`, `page`, `user`, `email`, `url`, `redirect`, `file`, `cmd`,
`debug`, `callback`, `jsonp`, `sort`, `filter`, `lang`, ...

---

## Chrome — Headless Browser Verification

`src/chrome/chrome.c` provides browser-based confirmation of XSS payload execution:

- Launches headless Chromium via CDP (Chrome DevTools Protocol)
- Injects payloads and listens for `alert()` / `confirm()` / `prompt()` dialogs
- Captures full-page screenshots and detects DOM mutations
- Reports execution success/failure with evidence

Requires `chromium` or `google-chrome` on the system.

---

## DeepBlue — Exploit Modules

A registry-driven exploit framework. Run standalone or integrated into a scan
with the `--deepblue` flag.

### Module Registry

- **`deepblue/module.dvr`** — master registry indexing all modules
- **`deepblue/module.json`** — structured metadata: affected service & version
  ranges, CVE ID, CVSS score, vulnerability type, required configuration,
  usage examples, and remediation guidance

### Lighttpd Modules

| CVE | Type | Affected Versions | Required Config | Script |
| --- | --- | --- | --- | --- |
| **CVE-2014-2323** | SQLi → RCE | < 1.4.35 | `mod_mysql_vhost` | `CVE-2014-2323.sh` |
| **CVE-2014-2324** | Directory Traversal | < 1.4.35 | `mod_evhost` / `mod_simple_vhost` | `CVE-2014-2324.sh` |
| **CVE-2018-19052** | Path Traversal | 1.4.40–1.4.50 | `mod_dirlisting` | `CVE-2018-19052.sh` |
| **CVE-2019-11072** | Denial of Service | 1.4.0–1.4.53 | Default | `CVE-2019-11072.py` |
| **CVE-2022-30780** | Denial of Service | < 1.4.56 | Default | `CVE-2022-30780.py` |

### Nginx Modules

| CVE | Type | Affected Versions | Required Config | CVSS | Script |
| --- | --- | --- | --- | --- | --- |
| **CVE-2013-2028** | Remote Code Execution | 1.3.9–1.4.0 | `ngx_http_rewrite_module` | 7.5 | `CVE-2013-2028.sh` |
| **CVE-2023-44487** | Denial of Service (HTTP/2 Rapid Reset) | 1.0.0–1.25.x | `http2` enabled | 7.5 | `CVE-2023-44487.py` |
| **CVE-2026-42945** | Remote Code Execution (NGINX Rift) | 0.6.27–1.30.0 | Rewrite with unnamed PCRE captures + `?` | 9.2 (CVSS 4.0) | `CVE-2026-42945/helper.py` |

**CVE-2026-42945 — NGINX Rift (Heap Buffer Overflow RCE)**

- **Vector**: the two-pass script engine in the rewrite module computes an
  undersized buffer when `?` appears in the replacement string alongside unnamed
  PCRE captures (`$1`, `$2`). The length pass sees `is_args=0` while the copy
  pass sees `is_args=1`, causing a heap overflow during URI escape expansion.
- **`helper.py`** performs reconnaissance: vulnerability check, configuration
  pattern identification, and heap feng shui via POST body sprays.
- **Active in the wild**: confirmed May 18, 2026
- **Mitigation**: upgrade to Nginx 1.30.1+ / NGINX Plus R36 P4; use named
  captures instead of unnamed; ensure ASLR is enabled

```shell
python3 deepblue/modules/nginx/CVE-2026-42945/helper.py --target 10.0.0.1 --all
```

---

## Atlas — Subdomain Engine

`src/atlas/sub.c` implements Sentinel's subdomain enumeration core: passive
source aggregation, active DNS brute-forcing, live-host validation, takeover
checks, and result deduplication. `atlas/sig.txt` contains supporting
signature/fingerprint data.

---

## Glassworm — CSRF / XXE Engine

`src/glassworm/` hosts Sentinel's request-level vulnerability engines:

| Component | Purpose |
| --- | --- |
| `src/glassworm/gw.c` | Entry point / dispatch for Glassworm engines |
| `src/glassworm/csrf/csrf.c` | CSRF detection and verification |
| `src/glassworm/xxe/xxe.c` | XXE detection |
| `glassworm/XXE/` | XML templates: base request, command injection, file read, and exfiltration variants |
| `glassworm/graphql/` | GraphQL introspection payloads |
| `glassworm/ssrf/payloads.txt` | SSRF payload list |

Run individual engines with `--csrf-only <url>` or `--xxe-only <url>`.

---

## Vulns — Deliberately Vulnerable Test Apps

The `vulns/` directory contains intentionally vulnerable Flask applications
used to test and demonstrate Sentinel's detection engines. **Do not expose
these to untrusted networks.**

| Path | Contents |
| --- | --- |
| `vulns/app.py` | Main vulnerable web app with multiple test pages |
| `vulns/xss.py` | Standalone XSS test app |
| `vulns/csrf/` | CSRF test app (`app.py`, `attacker.py`, Jinja templates) |
| `vulns/ssrf/low/` | SSRF (low difficulty) test app backed by a SQLite database |
| `vulns/test.py` | Test runner |

Example — start a test app and scan it:

```shell
python3 vulns/app.py &
./sentinel output --scan-url http://127.0.0.1:5000/ --no-proxy --no-ui
```

---

## Build & Installation

### Dependencies

```shell
# System packages
apt install -y gcc make pkg-config \
  libcurl4-openssl-dev libsdl3-dev libsdl3-ttf-dev libcjson-dev \
  tor python3 python3-pip chromium
```

Sentinel links against **libcurl**, **SDL3 + SDL3_ttf** (GUI), and **cjson**.

### Build

```shell
git clone https://github.com/redline1736/Sentinel.git
cd Sentinel
make          # or: make sanitize  for an ASan/UBSan-instrumented build
./setup.sh    # optional: installs Go-based tooling, WPScan, XSStrike, SecLists
```

| Make target | Description |
| --- | --- |
| `make` / `make all` | Build the `sentinel` binary |
| `make sanitize` | Build with AddressSanitizer + UBSan |
| `make clean` | Remove binary and objects |

### Verify

```shell
./sentinel            # prints usage
```

### Go tooling (used by the scan pipeline)

```shell
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/tomnomnom/assetfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/hahwul/dalfox/v2@latest
go install github.com/PentestPad/subzy@latest
go install github.com/haccer/subjack@latest
gem install wpscan
```

---

## CI/CD Pipeline

`.github/workflows/blank.yml` runs a build stage (system dependencies, Go
toolchain, Go security tools, WPScan, XSStrike, SecLists, `make` build) and a
test stage exercising the compiled binary against test targets.

---

## License

MIT — see [LICENSE](LICENSE).

## Disclaimer

Sentinel is a security assessment tool designed for authorized penetration
testing engagements. Users are responsible for complying with all applicable
laws and obtaining explicit written authorization before testing any target
systems. The developers assume no liability for misuse or damage caused by
this tool.