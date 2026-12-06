#!/usr/bin/env python3
"""
ghostquery/xss/xss.py

XSS scanning pipeline driven by Reconix results.

Usage:
    xss.py <target> <output_dir> [--reconix <reconix.txt>]

    <target>     Hostname or full URL (e.g. https://host/greet?x=1)
    <output_dir> Directory for dalfox.txt / xsstrike.txt
    --reconix    Explicit path to reconix.txt (URL list). If omitted,
                 the target URL itself is scanned.
"""

import os
import re
import shutil
import subprocess
import sys

import requests
from playwright.sync_api import sync_playwright

RECONIX_FILE = None
BASE_URL = None
OUT_DIR = None

USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")

XSSTRIKE_PATHS = [
    "/usr/share/xsstrike/xsstrike.py",
    "/opt/XSStrike/xsstrike.py",
    os.path.expanduser("~/XSStrike/xsstrike.py"),
    os.path.join(os.getcwd(), "XSStrike", "xsstrike.py"),
]


def run_dalfox():
    if not shutil.which("dalfox"):
        print("[!] dalfox not found in PATH - skipping")
        return

    dalfox_out = os.path.join(OUT_DIR, "dalfox.txt")
    if os.path.exists(dalfox_out):
        os.remove(dalfox_out)

    print("[*] Running Dalfox...")
    try:
        if RECONIX_FILE:
            if not (os.path.exists(RECONIX_FILE) and os.path.getsize(RECONIX_FILE) > 0):
                print("[!] reconix file empty - skipping dalfox")
                return
            subprocess.run(
                ["dalfox", "file", RECONIX_FILE,
                 "--worker", "10", "--skip-bav",
                 "--silence", "-o", dalfox_out],
                check=False,
            )
        else:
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

    out_file = os.path.join(OUT_DIR, "xsstrike.txt")

    if RECONIX_FILE:
        if not (os.path.exists(RECONIX_FILE) and os.path.getsize(RECONIX_FILE) > 0):
            print("[!] reconix file empty - skipping XSStrike")
            return

        with open(RECONIX_FILE, encoding="utf-8") as f:
            urls = [line.strip() for line in f if line.strip()]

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
        print(f"[*] Running XSStrike on {BASE_URL}...")
        with open(out_file, "a", encoding="utf-8") as fh:
            try:
                subprocess.run(
                    ["python3", xsstrike, "-u", BASE_URL, "--skip-dom"],
                    check=False,
                    timeout=300,
                    stdout=fh,
                    stderr=subprocess.STDOUT,
                )
            except subprocess.TimeoutExpired:
                print(f"[!] Timeout after 300s: {BASE_URL}")
            except Exception as e:  # noqa: BLE001
                print(f"[!] XSStrike error on {BASE_URL}: {e}")


def parse_args(argv):
    p = argparse.ArgumentParser(description="Sentinel XSS pipeline (dalfox + XSStrike)")
    p.add_argument("target",
                   help="Target hostname or full URL (e.g. https://host/greet?x=1)")
    p.add_argument("output_dir",
                   help="Output directory for results")
    p.add_argument("--reconix", dest="reconix_file", default=None,
                   help="Explicit path to reconix.txt. If omitted, "
                        "the target URL itself is scanned.")
    return p.parse_args(argv)


def main():
    global OUT_DIR, RECONIX_FILE, BASE_URL

    args = parse_args(sys.argv[1:])

    OUT_DIR = args.output_dir
    os.makedirs(OUT_DIR, exist_ok=True)

    # Resolve reconix path: explicit wins, else none (single-URL mode)
    if args.reconix_file:
        RECONIX_FILE = args.reconix_file
    else:
        RECONIX_FILE = None

    BASE_URL = args.target

    print(f"[*] Target : {args.target}")
    print(f"[*] Output dir   : {OUT_DIR}")
    reconix_status = "missing"
    if RECONIX_FILE and os.path.exists(RECONIX_FILE):
        reconix_status = "present"
    print(f"[*] Reconix      : {RECONIX_FILE} ({reconix_status})")

    # Scan.
    run_dalfox()
    run_xsstrike()

    print("[*] Done")
    print("    - dalfox.txt")
    print("    - xsstrike.txt")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Interrupted")
        sys.exit(130)