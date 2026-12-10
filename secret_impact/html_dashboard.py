"""Self-contained interactive HTML dashboard (no external assets, works offline).

The scan result is embedded as JSON inside a <script type="application/json"> block and rendered
by vanilla JavaScript (no libraries, no CDN). All dynamic text is HTML-escaped on render because
resource names come from the cluster and must be treated as untrusted. Every number, chart and
observation shown is computed from the embedded report; nothing is estimated or invented.

The page source lives in ``secret_impact/dashboard/``: ``template.html``, ``style.css`` and the
ordered ``js/*.js`` parts, which are inlined into one file at render time.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict

from .models import TOOL_NAME, TOOL_VERSION

_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard")
_PLACEHOLDER = re.compile(r"__(TITLE|TOOL|GENERATED|STYLE|SCRIPT|DATA)__")


def _embed(report: Dict[str, Any]) -> str:
    """JSON safe to embed inside a <script> element."""
    text = json.dumps(report, ensure_ascii=False, separators=(",", ":"))
    return (text.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def _read(*parts: str) -> str:
    with open(os.path.join(_DIR, *parts), encoding="utf-8") as fh:
        return fh.read()


def _script() -> str:
    names = sorted(n for n in os.listdir(os.path.join(_DIR, "js")) if n.endswith(".js"))
    return "\n".join(_read("js", n) for n in names)


def _html_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def render_html(report: Dict[str, Any]) -> str:
    """Render the dashboard. Placeholders are filled in one pass so data can never be re-substituted."""
    title = "Secret Dependency & Impact Report"
    values = {
        "TITLE": _html_escape(title),
        "TOOL": _html_escape("%s %s" % (TOOL_NAME, TOOL_VERSION)),
        "GENERATED": _html_escape(str(report.get("scan_finished", ""))),
        "STYLE": _read("style.css"),
        "SCRIPT": _script(),
        "DATA": _embed(report),
    }
    return _PLACEHOLDER.sub(lambda m: values[m.group(1)], _read("template.html"))
