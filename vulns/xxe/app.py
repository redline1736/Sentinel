#!/usr/bin/env python3
"""
Flask XXE lab — single file, three difficulty tiers.

    pip install flask
    python app.py        # → http://127.0.0.1:8080/

Intentionally vulnerable. Local only.
"""
import io
import os
import xml.sax
from xml.sax.handler import (
    ContentHandler, feature_external_ges, feature_external_pes,
)

from flask import Flask, request, send_file, Response

app = Flask(__name__)

BASE        = os.path.dirname(os.path.abspath(__file__))
PAYLOAD_DIR = os.path.join(BASE, "payloads")
SECRET_PATH = os.path.join(BASE, "secret.xml")

os.makedirs(PAYLOAD_DIR, exist_ok=True)


# ─── seed the target file and the attacker DTD ────────────────────────────
def _seed():
    defaults = {
        SECRET_PATH: "<flag>FLAG{xxe_file_read_2b7c}</flag>\n",
        os.path.join(PAYLOAD_DIR, "evil.dtd"): (
            '<!ENTITY xxe SYSTEM "file://' + SECRET_PATH + '">\n'
        ),
    }
    for path, body in defaults.items():
        if not os.path.exists(path):
            with open(path, "w") as f:
                f.write(body)

_seed()


# ═══════════════════════════════════════════════════════════════════════════
#  Parser — xml.sax with external entities ON (the vulnerable path)
# ═══════════════════════════════════════════════════════════════════════════

class _Collector(ContentHandler):
    def __init__(self):
        super().__init__()
        self.parts = []

    def characters(self, content):
        self.parts.append(content)

    def skippedEntity(self, name):
        self.parts.append(f"[skipped:{name}]")


def _parse(body: bytes) -> str:
    parser = xml.sax.make_parser()
    parser.setFeature(feature_external_ges, True)   # ← resolves SYSTEM entities
    try:
        parser.setFeature(feature_external_pes, True)  # parameter entities too
    except Exception:
        pass
    h = _Collector()
    parser.setContentHandler(h)
    parser.parse(io.BytesIO(body))
    return "".join(h.parts)


def _body() -> bytes:
    if "xml" in request.form:
        return request.form["xml"].encode("utf-8")
    return request.get_data()


def _handle(name: str, blocked: bytes = None):
    body = _body()
    if not body:
        return XXE_FORM.format(name=name, secret=SECRET_PATH), 200, {"Content-Type": "text/html"}
    if blocked and blocked in body:
        return f"blocked: {blocked.decode()} appears in the body\n", 403
    try:
        return _parse(body) or "(empty)\n"
    except xml.sax.SAXParseException as e:
        return (
            f"parse error: {e}\n\n"
            f"Note: external entities must resolve to well-formed XML. "
            f"Try file://{SECRET_PATH}. /etc/passwd is plain text — "
            "that needs OOB or error-based exfil.\n"
        ), 400


# ═══════════════════════════════════════════════════════════════════════════
#  CHALLENGES
# ═══════════════════════════════════════════════════════════════════════════

@app.route("/xxe/easy", methods=["GET", "POST"])
def easy():
    """No filter at all."""
    return _handle("easy")


@app.route("/xxe/medium", methods=["GET", "POST"])
def medium():
    """Blocks the literal byte sequence '<!ENTITY' in the raw body."""
    return _handle("medium", blocked=b"<!ENTITY")


@app.route("/xxe/hard", methods=["GET", "POST"])
def hard():
    """Blocks the literal byte sequence 'SYSTEM' in the raw body."""
    return _handle("hard", blocked=b"SYSTEM")


# ═══════════════════════════════════════════════════════════════════════════
#  SUPPORT
# ═══════════════════════════════════════════════════════════════════════════

@app.route("/payloads/<path:name>")
def payloads(name):
    return send_file(os.path.join(PAYLOAD_DIR, name))


@app.route("/")
def index():
    return Response(
        INDEX_HTML.replace("__SECRET_PATH__", SECRET_PATH),
        mimetype="text/html",
    )


XXE_FORM = """<!doctype html>
<html><head><meta charset="utf-8"><title>XXE {name}</title>
<style>body{{font:14px/1.45 system-ui,sans-serif;max-width:820px;margin:24px auto;padding:0 16px}}
code{{background:#eee;padding:1px 4px;border-radius:3px}}</style></head><body>
<h2>XXE challenge: {name}</h2>
<p>secret file: <code>{secret}</code> (well-formed XML, contains the flag)</p>
<form method="post">
<textarea name="xml" rows="9" cols="80"><!DOCTYPE r [
  <!ENTITY xxe SYSTEM "file://{secret}">
]>
<r>&amp;xxe;</r></textarea><br>
<input type="submit" value="Parse">
</form>
<p>Raw test:</p>
<pre>curl -H 'Content-Type: application/xml' --data-binary @payload.xml \\
  http://127.0.0.1:8080/xxe/{name}</pre>
<p><a href="/">back</a></p>
</body></html>"""


INDEX_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>XXE lab</title>
<style>body{font:14px/1.45 system-ui,sans-serif;max-width:820px;margin:24px auto;padding:0 16px}
code{background:#eee;padding:1px 4px;border-radius:3px}
details{margin:4px 0}summary{cursor:pointer;color:#036}
.warn{background:#fee;border:1px solid #f99;padding:8px 12px;border-radius:4px}</style>
</head><body>
<h1>XXE lab</h1>
<p class="warn"><strong>Intentionally vulnerable. Local only.</strong></p>

<h2>Challenges</h2>
<ul>
 <li><a href="/xxe/easy">/xxe/easy</a> — no filter
  <details><summary>hint</summary>Read <code>file://__SECRET_PATH__</code> with a <code>&lt;!ENTITY xxe SYSTEM "…"&gt;</code>.</details></li>

 <li><a href="/xxe/medium">/xxe/medium</a> — blocks the bytes <code>&lt;!ENTITY</code>
  <details><summary>hint</summary>Send the same XML as UTF-16 with a BOM. The byte check misses it; expat decodes and processes it.</details></li>

 <li><a href="/xxe/hard">/xxe/hard</a> — blocks the bytes <code>SYSTEM</code>
  <details><summary>hint</summary>
   <ol>
    <li>Use <code>PUBLIC "-//x//EN" "file://__SECRET_PATH__"</code> instead of <code>SYSTEM</code>.</li>
    <li>Or declare a parameter entity with <code>PUBLIC</code> that loads
        <code>/payloads/evil.dtd</code> — that DTD contains the <code>SYSTEM</code>,
        so the filter on the body never sees it.</li>
   </ol>
  </details></li>
</ul>

<h2>Support</h2>
<ul>
 <li><a href="/payloads/evil.dtd">/payloads/evil.dtd</a> — external DTD used by hard tier</li>
</ul>
</body></html>
"""


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=False)