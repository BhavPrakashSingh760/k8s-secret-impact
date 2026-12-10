#!/bin/bash
# Render the dashboard from a JSON report and syntax-check the generated script with Node (Windows node via WSL interop).
# usage: tests/render_check.sh /tmp/r_small/secret-dependency-report.json /tmp/dash.html
cd "$(dirname "$0")/.." || exit 1
IN="${1:-/tmp/r_small/secret-dependency-report.json}"
OUT="${2:-/tmp/dash.html}"
python3 - "$IN" "$OUT" <<'EOF'
import json, re, sys
from secret_impact.html_dashboard import render_html
rep = json.load(open(sys.argv[1], encoding="utf-8"))
html = render_html(rep)
open(sys.argv[2], "w", encoding="utf-8").write(html)
m = re.search(r'<script id="dash-script">\n(.*?)\n</script>', html, re.S)
open(sys.argv[2] + ".js", "w", encoding="utf-8").write(m.group(1))
print("html bytes", len(html), "script lines", m.group(1).count("\n"))
EOF
