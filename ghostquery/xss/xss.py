#!/usr/bin/env python3
"""
ghostquery/xss/xss.py — JS route harvester + XSS scanner.

Usage:
    python3 ghostquery/xss/xss.py <target-url> <output-dir> [--gobuster <file>]

Arguments:
    <target-url>     Full URL or bare hostname. Examples:
                        https://example.com/greet
                        https://example.com/search?q=test
                        example.com
    <output-dir>     Directory to write routes.txt / urls.txt / *.txt results.

Options:
    --gobuster PATH  Explicit path to a gobuster.txt file. If omitted, the
                     script auto-detects <output-dir>/gobuster.txt.

Pipeline:
    1. Normalize the target into (base_url, seed_url).
    2. Load gobuster.txt (explicit path or <output-dir>/gobuster.txt).
       * gobuster paths are joined against base_url.
    3. Crawl the seed URL + all gobuster URLs (same-origin, bounded) for JS.
    4. Extract routes & query params from JS bundles.
    5. Union of {seed_url, gobuster_urls, JS-extracted routes}.
    6. Keep only URLs with query params → urls.txt.
    7. Run Dalfox + XSStrike on those URLs.

Requires: dalfox, XSStrike, playwright (chromium), requests.
Gobuster is NOT run here — it must be produced upstream.
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
from urllib.parse import urljoin, urlparse, parse_qs, urlsplit, urlunsplit

from matplotlib.pylab import rint
import requests
from playwright.sync_api import sync_playwright

RECONIX_FILE = None
BASE_URL = None
OUT_DIR = None

USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")

XSSTRIKE_PATHS = [
    "/opt/XSStrike/xsstrike.py",
    "/usr/share/XSStrike/xsstrike.py",
    os.path.join(os.getcwd(), "XSStrike", "xsstrike.py"),
]


def run_dalfox():
    if not shutil.which("dalfox"):
        print("[!] dalfox not found in PATH - skipping")
        return


    dalfox_out = os.path.join(OUT_DIR, "dalfox.txt")
    if os.path.exists(dalfox_out):
        os.remove(dalfox_out)
    if RECONIX_FILE:
        print("[*] Running Dalfox...")
        try:
            subprocess.run(
                ["dalfox", "file", RECONIX_FILE,
                "--worker", "10", "--skip-bav",
                "--silence", "-o", dalfox_out],
                check=False,
            )
        except Exception as e:  # noqa: BLE001
            print(f"[!] dalfox failed: {e}")
    else:
        print("[*] Running Dalfox...")
        try:
            subprocess.run(
                ["dalfox", BASE_URL,
                "--worker", "10", "--skip-bav",
                "--silence", "-o", dalfox_out],
                check=False,
                )
        except Exception as e:  # noqa: BLE001
            print(f"[!] dalfox failed: {e}")



def find_xsstrike():
    for p in XSSTRIKE_PATHS:
        if os.path.isfile(p):
            return p
    return None


def run_xsstrike():
    xsstrike = find_xsstrike()
    if not xsstrike:
        print(f"[!] XSStrike not found (tried: {', '.join(XSSTRIKE_PATHS)}) - skipping")
        return
    if RECONIX_FILE:
        if not (os.path.exists(RECONIX_FILE) and os.path.getsize(RECONIX_FILE) > 0):
            print("[!] urls.txt empty - skipping XSStrike")
            return

        with open(RECONIX_FILE, encoding="utf-8") as f:
            urls = [line.strip() for line in f if line.strip()]

        out_file = os.path.join(OUT_DIR, "xsstrike.txt")
        print(f"[*] Running XSStrike on {len(urls)} URLs...")
    
        with open(out_file, "a", encoding="utf-8") as fh:
            for i, url in enumerate(urls, 1):
                print(f"[XSStrike {i}/{len(urls)}] {url}")
                try:
                    subprocess.run(
                        ["python3", xsstrike, "-u", url, "--skip-dom"],
                        check=False,
                        timeout=300,
                        stdout=fh,
                        stderr=subprocess.STDOUT,
                    )
                except subprocess.TimeoutExpired:
                    print(f"[!] Timeout after 300s: {url}")
                except Exception as e:  # noqa: BLE001
                    print(f"[!] XSStrike error on {url}: {e}")
    else: 
 
        try:
            subprocess.run(
                ["python3", xsstrike, "-u", BASE_URL, "--skip-dom"],
                check=False,
                timeout=300,
                stdout=fh,
                stderr=subprocess.STDOUT,
            )
        except subprocess.TimeoutExpired:
                    print(f"[!] Timeout after 300s: {url}")
        except Exception as e:  # noqa: BLE001
            print(f"[!] XSStrike error on {url}: {e}")



# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def parse_args(argv):
    p = argparse.ArgumentParser(
        description="JS route harvester + XSS scanner (target URL + gobuster.txt).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("target",
                   help="Target hostname or full URL (e.g. https://host/greet?x=1)")
    p.add_argument("output_dir",
                   help="Output directory for routes.txt / urls.txt / results")
    p.add_argument("--reconix", dest="reconix_file", default=None,
                   help="Explicit path to reconix.txt. If omitted, "
                        "auto-detects <output_dir>/reconix.txt")
    return p.parse_args(argv)


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
def main():
    global OUT_DIR, RECONIX_FILE, BASE_URL

    args = parse_args(sys.argv[1:])

    OUT_DIR = args.output_dir
    os.makedirs(OUT_DIR, exist_ok=True)


    # Resolve reconix path: explicit wins, else <OUT_DIR>/reconix.txt
    if args.reconix_file:
        RECONIX_FILE = args.reconix_file
    else:
        RECONIX_FILE = None

    BASE_URL = args.target

    print(f"[*] Target : {args.target}")
    print(f"[*] Output dir   : {OUT_DIR}")
    print(f"[*] Reconix      : {RECONIX_FILE} "
          f"({'present' if os.path.exists(RECONIX_FILE) else 'missing'})")
    
    # 5. Scan.
    run_dalfox()
    run_xsstrike()

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user")
        sys.exit(130)