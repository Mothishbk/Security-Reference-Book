#!/usr/bin/env python3
"""Embed srb_data.json into srb_site.html safely for a <script type=application/json> block."""
import json, sys

data_path = "/home/claude/srb_data.json"
tpl_path  = "/home/claude/srb_site.html"
out_path  = sys.argv[1] if len(sys.argv) > 1 else "/mnt/user-data/outputs/SRB_WebView.html"

# Re-serialize compactly and deterministically.
data = json.load(open(data_path, encoding="utf-8"))
js = json.dumps(data, ensure_ascii=False, separators=(",", ":"))

# Safe embedding: escape characters that could break out of the <script> block
# or the HTML parser. All remain valid JSON escapes that JSON.parse restores.
js = (js.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("�", "\\uFFFD")
        .replace(" ", "\\u2028")
        .replace(" ", "\\u2029"))

tpl = open(tpl_path, encoding="utf-8").read()
assert "__DATA__" in tpl, "placeholder __DATA__ missing from template"
html = tpl.replace("__DATA__", js, 1)

open(out_path, "w", encoding="utf-8").write(html)

# sanity checks
assert "</script>" not in js, "data still contains literal </script>"
print("wrote", out_path, "bytes", len(html))
print("data chars:", len(js), "| contains '</script':", "</script" in js)
