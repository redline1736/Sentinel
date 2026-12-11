#!/usr/bin/env python3
"""
Flask LFI/RFI lab — single file, self-contained.

    pip install flask requests
    python app.py          # → http://127.0.0.1:8080/

Six challenges across three difficulty tiers each.
Intentionally vulnerable. Do NOT deploy outside localhost.
"""
import os
import platform
from urllib.parse import urlparse

import requests
from flask import (
    Flask, request, send_file, abort, redirect, Response,
)

app = Flask(__name__)

BASE        = os.path.dirname(os.path.abspath(__file__))
FILES_DIR   = os.path.join(BASE, "files")
PAYLOAD_DIR = os.path.join(BASE, "payloads")
SELF        = "http://127.0.0.1:8080"

for _d in (FILES_DIR, PAYLOAD_DIR):
    os.makedirs(_d, exist_ok=True)


# ─── seed default files / payloads ────────────────────────────────────────
def _seed():
    defaults = {
        os.path.join(FILES_DIR, "readme.txt"): "Welcome to the lab.\n",
        os.path.join(FILES_DIR, "about.txt"):  "LFI/RFI lab, local only.\n",
        os.path.join(PAYLOAD_DIR, "exec.py"): (
            'output = "<h2>RFI proof (exec)</h2>"\n'
            f'output += "<p>host: {platform.node()}</p>"\n'
            f'output += "<p>cwd: {os.getcwd()}</p>"\n'
        ),
        os.path.join(PAYLOAD_DIR, "tpl.html"): (
            "<h2>Remote template</h2>\n"
            "<p>7*7 = {{ 7*7 }}</p>\n"
            "<p>{{ config }}</p>\n"
        ),
    }
    for path, body in defaults.items():
        if not os.path.exists(path):
            with open(path, "w") as f:
                f.write(body)

_seed()


# ═══════════════════════════════════════════════════════════════════════════
#  LFI CHALLENGES
# ═══════════════════════════════════════════════════════════════════════════

@app.route("/lfi/easy")
def lfi_easy():
    """BUG: no validation at all — absolute paths pass straight through."""
    name = request.args.get("file", "readme.txt")
    path = name if os.path.isabs(name) else os.path.join(FILES_DIR, name)
    return send_file(path)


@app.route("/lfi/medium")
def lfi_medium():
    """
    BUG: strips '../' only once, and only blocks leading '/'.
    Classic 'sanitize traversal once' filter — bypass with '....//'.
    """
    name = request.args.get("file", "readme.txt")
    if name.startswith("/"):
        abort(403)
    name = name.replace("../", "")           # ← one-pass strip
    path = os.path.join(FILES_DIR, name)
    return send_file(path)


@app.route("/lfi/hard")
def lfi_hard():
    """
    BUG: startswith check on the *unresolved* path.
    '/app/files/../../etc/passwd' starts with '/app/files/' as a string,
    but send_file() resolves the traversal.
    """
    name = request.args.get("file", "readme.txt")
    path = os.path.join(FILES_DIR, name)
    if not path.startswith(FILES_DIR + os.sep):
        abort(403)
    return send_file(path)


# ═══════════════════════════════════════════════════════════════════════════
#  RFI CHALLENGES  (fetch remote Python and exec it)
# ═══════════════════════════════════════════════════════════════════════════

def _fetch_and_exec(url: str):
    code = requests.get(url, timeout=3).text          # follows redirects
    g = {"__name__": "remote"}
    exec(compile(code, url, "exec"), g)               # ← the actual RFI
    return g.get("output", "remote code executed")


@app.route("/rfi/easy")
def rfi_easy():
    """BUG: fetch + exec with no validation whatsoever."""
    url = request.args.get("url", SELF + "/payloads/exec.py")
    return _fetch_and_exec(url)


@app.route("/rfi/medium")
def rfi_medium():
    """
    BUG: blocks literal 'localhost' / '127.0.0.1' in hostname,
    but 0.0.0.0, [::1], 127.1, 2130706433, etc. all reach loopback.
    """
    url = request.args.get("url", "")
    if not url:
        abort(400, "give me ?url=")
    p = urlparse(url)
    if p.hostname in {"localhost", "127.0.0.1"}:
        abort(403, "loopback blocked")
    return _fetch_and_exec(url)


@app.route("/rfi/hard")
def rfi_hard():
    """
    BUG: allowlists host:port, but requests follows redirects by default.
    Use the app's own open redirect (/redirect) to reach an attacker host.
    """
    url = request.args.get("url", "")
    if not url:
        abort(400, "give me ?url=")
    p = urlparse(url)
    if p.hostname != "127.0.0.1" or p.port != 8080:
        abort(403, "only 127.0.0.1:8080 allowed")
    return _fetch_and_exec(url)                       # ← redirects followed


# ═══════════════════════════════════════════════════════════════════════════
#  SUPPORT ROUTES  (these are what make the labs above self-contained)
# ═══════════════════════════════════════════════════════════════════════════

@app.route("/payloads/<path:name>")
def payloads(name):
    """Serves the 'trusted origin' — used by easy/medium RFI demos."""
    return send_file(os.path.join(PAYLOAD_DIR, name))


@app.route("/redirect")
def open_redirect():
    """Deliberate open redirect. Consumed by the hard RFI challenge."""
    return redirect(request.args.get("to", "/"))


@app.route("/")
def index():
    return Response(INDEX_HTML, mimetype="text/html")


INDEX_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>LFI/RFI lab</title>
<style>body{font:14px/1.45 system-ui,sans-serif;max-width:820px;margin:24px auto;padding:0 16px}
code{background:#eee;padding:1px 4px;border-radius:3px}
details{margin:4px 0}summary{cursor:pointer;color:#036}
.warn{background:#fee;border:1px solid #f99;padding:8px 12px;border-radius:4px}</style>
</head><body>
<h1>LFI / RFI lab</h1>
<p class="warn"><strong>Intentionally vulnerable. Local only.</strong></p>

<h2>LFI</h2>
<ul>
 <li><a href="/lfi/easy?file=readme.txt">/lfi/easy</a> — no validation
  <details><summary>hint</summary>Try <code>?file=/etc/passwd</code></details></li>
 <li><a href="/lfi/medium?file=readme.txt">/lfi/medium</a> — strips ../ once
  <details><summary>hint</summary>Bypass the one-pass replace with <code>?file=....//....//....//etc/passwd</code></details></li>
 <li><a href="/lfi/hard?file=readme.txt">/lfi/hard</a> — startswith on unresolved path
  <details><summary>hint</summary>Traversal still starts with the base string: <code>?file=../../etc/passwd</code></details></li>
</ul>

<h2>RFI (fetch remote .py and exec)</h2>
<ul>
 <li><a href="/rfi/easy?url=http://127.0.0.1:8080/payloads/exec.py">/rfi/easy</a> — no filter
  <details><summary>hint</summary>Point at any URL: <code>?url=http://0.0.0.0:8080/payloads/exec.py</code></details></li>
 <li><a href="/rfi/medium?url=http://0.0.0.0:8080/payloads/exec.py">/rfi/medium</a> — blocks localhost/127.0.0.1
  <details><summary>hint</summary>Use <code>0.0.0.0</code>, <code>127.1</code>, or <code>[::1]</code></details></li>
 <li><a href="/rfi/hard">/rfi/hard</a> — allowlists 127.0.0.1:8080, but follows redirects
  <details><summary>hint</summary>
   Start a second server: <code>cd payloads &amp;&amp; python -m http.server 8000</code>.<br>
   Then hit <code>/rfi/hard?url=http://127.0.0.1:8080/redirect?to=http://127.0.0.1:8000/exec.py</code>.
   The hostname check passes, <code>/redirect</code> 302s to port 8000, requests follows.
  </details></li>
</ul>

<h2>Support</h2>
<ul>
 <li><a href="/payloads/exec.py">/payloads/exec.py</a> — trusted-origin payload</li>
 <li><a href="/redirect?to=https://example.com">/redirect?to=…</a> — open redirect</li>
</ul>
</body></html>
"""


if __name__ == "__main__":
    # Bind loopback only — never 0.0.0.0.
    app.run(host="0.0.0.0", port=8080, debug=False)