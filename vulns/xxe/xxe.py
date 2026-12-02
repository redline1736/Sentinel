#!/usr/bin/env python3
"""
vuln-xxe — a DVWA-style XXE lab in Flask.

    pip install flask lxml
    python3 app.py        ->  http://127.0.0.1:5000

Levels
    low         no filtering, external entities resolved, content echoed back
    medium      naive blacklist on the raw body (file:// , http(s):// , <!ENTITY % , PUBLIC)
                bypass: file:/etc/passwd  (single slash)
    high        parser still vulnerable, but no value is ever echoed -> blind/OOB only
    impossible  DTD loading + entity resolution disabled (defusedxml behaviour)
"""
import os
import re
import threading
from datetime import datetime

from flask import Flask, request, redirect, url_for, render_template_string
from lxml import etree

APP_DIR = os.path.dirname(os.path.abspath(__file__))
OOB_LOG = os.path.join(APP_DIR, "oob_hits.log")
_oob_lock = threading.Lock()

app = Flask(__name__)
LEVELS = ["low", "medium", "high", "impossible"]

# ---------- the 'medium' level's naive blacklist ----------
MEDIUM_BLACKLIST = re.compile(
    r"file\s*://|<!ENTITY\s+%|https?://|PUBLIC", re.IGNORECASE
)

DEFAULT_PAYLOAD = {
    "low": """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE test [
  <!ENTITY data SYSTEM "file:///etc/passwd">
]>
<test>
  <title>XXE test</title>
  <author>&data;</author>
</test>""",
    "medium": """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE test [
  <!ENTITY data SYSTEM "file:/etc/passwd">
]>
<test>
  <title>XXE test</title>
  <author>&data;</author>
</test>""",
    "high": """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE test [
  <!ENTITY ping SYSTEM "http://127.0.0.1:5000/oob/high-ping">
]>
<test>
  <title>blind XXE</title>
  <author>&ping;</author>
</test>""",
    "impossible": """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE test [
  <!ENTITY data SYSTEM "file:///etc/passwd">
]>
<test>
  <title>XXE test</title>
  <author>&data;</author>
</test>""",
}

# ---------- parsers ----------
def vulnerable_parser():
    """What most apps ship by accident: DTDs loaded, entities expanded."""
    return etree.XMLParser(
        load_dtd=True,
        no_network=False,
        resolve_entities=True,
        dtd_validation=False,
        attribute_defaults=False,
        huge_tree=False,
    )

def safe_parser():
    """defusedxml-style: no DTD, no external entity resolution."""
    return etree.XMLParser(
        load_dtd=False,
        no_network=True,
        resolve_entities=False,
        dtd_validation=False,
        attribute_defaults=False,
        huge_tree=False,
    )

# ---------- level runner ----------
def run_level(level, raw):
    result = {"level": level, "error": None, "fields": [], "info": "", "blind": False}

    if level == "medium" and MEDIUM_BLACKLIST.search(raw):
        result["error"] = "Blocked by the naive filter."
        result["info"] = "blacklisted: file://, http(s)://, <!ENTITY %, PUBLIC"
        return result

    parser = safe_parser() if level == "impossible" else vulnerable_parser()
    try:
        root = etree.fromstring(raw.encode("utf-8", "replace"), parser=parser)
    except etree.XMLSyntaxError as exc:
        result["error"] = f"XML parse error: {exc}"
        return result

    result["info"] = f"parsed <{etree.QName(root).localname}> successfully"

    if level == "high":
        # blind: never show the parsed values
        result["blind"] = True
        result["fields"] = [(etree.QName(el).localname, None) for el in root.iter()]
        return result

    for el in root.iter():
        text = "".join(el.itertext()).strip()
        if text:
            result["fields"].append((etree.QName(el).localname, text[:4000]))
    return result

# ---------- OOB catcher (makes the 'high' level testable on localhost) ----------
@app.route("/oob", defaults={"tag": "generic"})
@app.route("/oob/<path:tag>")
def oob(tag):
    line = (f"{datetime.utcnow().isoformat(timespec='seconds')}Z  "
            f"from={request.remote_addr}  tag={tag}  "
            f"query={request.query_string.decode('latin-1') or '-'}")
    with _oob_lock:
        with open(OOB_LOG, "a") as fh:
            fh.write(line + "\n")
    print("[oob]", line)
    return ("ok", 200, {"Content-Type": "text/plain"})

@app.route("/oob/hits")
def oob_hits():
    hits = []
    if os.path.exists(OOB_LOG):
        with open(OOB_LOG) as fh:
            hits = fh.readlines()[-200:]
    page = """<!doctype html><html><body style="font-family:monospace;background:#111;color:#ddd;padding:20px">
    <h2 style="color:#4da3ff">OOB hits</h2>
    <pre>%(body)s</pre>
    <p><a style="color:#4da3ff" href="/xxe/high">&larr; back to high level</a> |
       <a style="color:#4da3ff" href="/oob/clear">clear</a></p></body></html>"""
    return page % {"body": "".join(hits) or "(no callbacks yet)"}

@app.route("/oob/clear")
def oob_clear():
    with _oob_lock:
        open(OOB_LOG, "w").close()
    return redirect(url_for("oob_hits"))

# ---------- UI ----------
PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>vuln-xxe :: {{ level }}</title>
<style>
 body{background:#0f1115;color:#d7dce2;font-family:system-ui,sans-serif;max-width:980px;margin:28px auto;padding:0 16px}
 h1{font-size:20px;margin:0 0 4px} .sub{color:#8b95a3;font-size:13px;margin-bottom:18px}
 nav a{color:#9aa4b2;text-decoration:none;padding:6px 12px;border:1px solid #262c36;border-radius:6px;margin-right:6px;font-size:13px}
 nav a.on{color:#0f1115;background:#4da3ff;border-color:#4da3ff;font-weight:600}
 textarea{width:100%;height:210px;background:#171b22;color:#e6edf3;border:1px solid #262c36;border-radius:8px;padding:12px;font-family:ui-monospace,monospace;font-size:13px}
 button{margin-top:10px;background:#4da3ff;color:#0f1115;border:0;border-radius:6px;padding:9px 18px;font-weight:700;cursor:pointer}
 .card{background:#171b22;border:1px solid #262c36;border-radius:8px;padding:14px;margin-top:18px}
 .err{color:#ff6b6b} .ok{color:#5dd39e} pre{white-space:pre-wrap;word-break:break-all;margin:6px 0;color:#c8d1dc;font-size:12.5px}
 table{border-collapse:collapse;width:100%} td{border-top:1px solid #262c36;padding:6px;vertical-align:top;font-size:13px}
 td:first-child{color:#8b95a3;width:120px;font-family:ui-monospace,monospace}
 code{background:#0b0e12;padding:1px 5px;border-radius:4px;color:#7fd1ff}
</style></head><body>
<h1>vuln-xxe</h1>
<div class="sub">DVWA-style XML External Entity lab &mdash; pick a difficulty, submit XML, inspect the parser.</div>
<nav>
{% for l in levels %}<a class="{{ 'on' if l == level }}" href="/xxe/{{ l }}">{{ l }}</a>{% endfor %}
<a href="/oob/hits">oob hits</a>
</nav>

<form method="post">
 <textarea name="xml" spellcheck="false">{{ xml }}</textarea>
 <button type="submit">Parse XML</button>
</form>

{% if result %}
<div class="card">
 {% if result.error %}
   <div class="err">[!] {{ result.error }}</div>
   {% if result.info %}<div class="sub">{{ result.info }}</div>{% endif %}
 {% else %}
   <div class="ok">[+] {{ result.info }}</div>
   {% if result.blind %}
     <div class="sub">blind mode: no values returned. Prove execution with OOB:
       check <a style="color:#4da3ff" href="/oob/hits">/oob/hits</a>.</div>
   {% endif %}
   <table>
   {% for name, value in result.fields %}
     <tr><td>{{ name }}</td><td><pre>{{ value if value is not none else '(hidden)' }}</pre></td></tr>
   {% endfor %}
   </table>
 {% endif %}
 <details style="margin-top:10px"><summary class="sub">raw XML sent</summary>
   <pre>{{ result.raw }}</pre></details>
</div>
{% endif %}

<div class="card">
 <b>Level notes</b>
 <div class="sub" style="margin-top:6px">
  low: no filter &middot; medium: blacklist <code>file://</code> <code>http(s)://</code> <code>&lt;!ENTITY %</code> &mdash; try <code>file:/etc/passwd</code>
  &middot; high: blind, use <code>http://127.0.0.1:5000/oob/&lt;tag&gt;</code> &middot; impossible: DTD + entities disabled
 </div>
</div>
</body></html>"""

@app.route("/")
def index():
    return redirect(url_for("xxe", level="low"))

@app.route("/xxe/<level>", methods=["GET", "POST"])
def xxe(level):
    if level not in LEVELS:
        return redirect(url_for("xxe", level="low"))
    xml_in = request.form.get("xml", DEFAULT_PAYLOAD[level])
    result = None
    if request.method == "POST":
        result = run_level(level, xml_in)
        result["raw"] = xml_in
    return render_template_string(PAGE, level=level, levels=LEVELS,
                                  xml=xml_in, result=result)

if __name__ == "__main__":
    # threaded=True is required: the 'high' level makes the app fetch itself
    app.run(host="0.0.0.0", port=80, threaded=True)