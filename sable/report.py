"""Report rendering for Sable: Markdown and a small pure-Python PDF writer.

Public API
----------
``render_markdown(report: dict) -> str``
    Turn a plain report dictionary into a structured Markdown document.

``markdown_to_pdf(md: str, title: str = "Sable Security Report") -> bytes``
    Render the Markdown subset produced by ``render_markdown`` (and common
    Markdown in general) to a valid PDF 1.4 file using only the standard
    library.  A4 portrait, built-in Type1 fonts, no external resources.

Only the Python standard library is used.  Both functions are deterministic
for the same input.
"""

from __future__ import annotations

import re
import zlib
from typing import Any, Iterable

SEVERITIES = ("critical", "high", "medium", "low", "info")
_SEV_RANK = {name: idx for idx, name in enumerate(SEVERITIES)}

_DEFAULT_LIMITATIONS = (
    "Sable uses local heuristics, free public threat feeds and optional local AI. "
    "It is not a certified antivirus, EDR or penetration test.",
    "Detection results can be wrong in both directions. Treat severity labels as "
    "guidance and verify important findings by hand.",
    "Threat-map locations for news items are inferred from words in the headline. "
    "They can point to an attacker, a victim or a topic, and are not proof of origin.",
    "Feed data is provided by third parties. Check each source's terms before "
    "commercial use or redistribution.",
)


# ---------------------------------------------------------------------------
# Markdown rendering
# ---------------------------------------------------------------------------


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    s = str(value)
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in s):
        s = "".join(ch for ch in s if not (0xD800 <= ord(ch) <= 0xDFFF))
    return s.strip()


def _oneline(value: Any) -> str:
    return re.sub(r"\s+", " ", _text(value)).strip()


def _cell(value: Any) -> str:
    """Make a value safe for a Markdown table cell."""
    s = _oneline(value).replace("|", "\\|")
    return s if s else "-"


def _to_int(value: Any, default: int = 0) -> int:
    try:
        if value is None or value == "":
            return default
        return int(value)
    except (TypeError, ValueError):
        return default


def _sev(value: Any) -> str:
    s = _oneline(value).lower()
    if s in _SEV_RANK:
        return s
    if s in ("moderate", "med", "warning"):
        return "medium"
    if s in ("informational", "info"):
        return "info"
    if s in ("crit", "severe"):
        return "critical"
    return "info"


def _trunc_date(value: Any) -> str:
    s = _oneline(value)
    if len(s) > 19 and re.match(r"^\d{4}-\d{2}-\d{2}T", s):
        return s[:19]
    return s


def _fenced(text: str) -> str:
    text = _text(text).replace("\r\n", "\n").replace("\r", "\n")
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}text\n{text}\n{fence}"


def _inline_code(text: Any) -> str:
    s = _oneline(text)
    if not s:
        return ""
    longest = max((len(m) for m in re.findall(r"`+", s)), default=0)
    ticks = "`" * (longest + 1)
    pad = " " if (s.startswith("`") or s.endswith("`")) else ""
    return f"{ticks}{pad}{s}{pad}{ticks}"


def _md_link(label: str, url: str) -> str:
    label = _oneline(label).replace("[", "\\[").replace("]", "\\]") or "link"
    url = _oneline(url)
    if not url:
        return label
    if url.startswith(("http://", "https://")) and not re.search(r"[()\s]", url):
        return f"[{label}]({url})"
    if url.startswith(("http://", "https://")):
        return f"[{label}](<{url}>)"
    return label


def _derive_risk(counts: dict[str, int]) -> str:
    if counts.get("critical", 0) or counts.get("high", 0):
        return "elevated"
    if counts.get("medium", 0) or counts.get("low", 0):
        return "watch"
    return "quiet"


def _compose_headline(counts: dict[str, int], total_open: int, total_resolved: int) -> str:
    if total_open == 0:
        base = "No open alerts in this period."
    else:
        top = ", ".join(
            f"{counts[s]} {s}" for s in SEVERITIES if counts.get(s, 0) > 0
        )
        base = f"{total_open} open alert(s) this period ({top})."
    if total_resolved:
        base += f" {total_resolved} alert(s) resolved."
    return base


def _as_dicts(value: Any) -> list[dict]:
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def _as_strings(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    out = []
    for item in value:
        s = _text(item)
        if s:
            out.append(s)
    return out


def _alert_meta_line(alert: dict) -> str:
    bits = []
    if _oneline(alert.get("module")):
        bits.append(f"**Module:** {_inline_code(alert.get('module'))}")
    if _oneline(alert.get("created_at")):
        bits.append(f"**Detected:** {_trunc_date(alert.get('created_at'))}")
    if _oneline(alert.get("status")):
        bits.append(f"**Status:** {_oneline(alert.get('status'))}")
    if _oneline(alert.get("source")):
        bits.append(f"**Source:** {_oneline(alert.get('source'))}")
    if _oneline(alert.get("mitre")):
        bits.append(f"**MITRE ATT&CK:** {_inline_code(alert.get('mitre'))}")
    return " · ".join(bits)


def render_markdown(report: dict) -> str:
    """Render a Sable report dictionary as Markdown."""
    if not isinstance(report, dict):
        report = {}
    lines: list[str] = []
    add = lines.append

    # Title and metadata ----------------------------------------------------
    title = _oneline(report.get("title")) or "Sable Security Report"
    add(f"# {title}")
    meta_bits = []
    if _oneline(report.get("generated_at")):
        meta_bits.append(f"Generated: {_trunc_date(report.get('generated_at'))}")
    if _oneline(report.get("host")):
        meta_bits.append(f"Host: {_oneline(report.get('host'))}")
    if _oneline(report.get("period")):
        meta_bits.append(f"Period: {_oneline(report.get('period'))}")
    if meta_bits:
        add("")
        add("_" + " · ".join(meta_bits) + "_")

    # Executive summary -----------------------------------------------------
    add("")
    add("## Executive summary")
    add("")
    summary = report.get("summary") if isinstance(report.get("summary"), dict) else {}
    open_raw = summary.get("open_alerts") if isinstance(summary.get("open_alerts"), dict) else {}
    counts = {s: _to_int(open_raw.get(s)) for s in SEVERITIES}
    total_open = _to_int(summary.get("total_open"), sum(counts.values()))
    total_resolved = _to_int(summary.get("total_resolved"), 0)
    risk = _oneline(summary.get("risk")).lower() or _derive_risk(counts)
    headline = _oneline(summary.get("headline")) or _compose_headline(
        counts, total_open, total_resolved
    )
    add(f"**Risk level:** {risk.capitalize()}  ")
    add(f"**Open alerts:** {total_open} · **Resolved alerts:** {total_resolved}")
    add("")
    add(headline)
    add("")
    add("| Severity | Open alerts |")
    add("| --- | ---: |")
    for sev in SEVERITIES:
        add(f"| {sev.capitalize()} | {counts[sev]} |")
    add(f"| **Total open** | **{total_open}** |")
    notes = _as_strings(summary.get("notes"))
    if notes:
        add("")
        for note in notes:
            add(f"- {_oneline(note)}")

    # Alerts ----------------------------------------------------------------
    add("")
    add("## Alerts")
    add("")
    alerts = _as_dicts(report.get("alerts"))
    alerts.sort(
        key=lambda a: (
            0 if _oneline(a.get("status")).lower() in ("", "open", "new") else 1,
            _SEV_RANK.get(_sev(a.get("severity")), 5),
        )
    )
    if not alerts:
        add("_None recorded in this period._")
    else:
        cap = 40
        for alert in alerts[:cap]:
            sev = _sev(alert.get("severity"))
            atitle = _oneline(alert.get("title")) or "Untitled alert"
            add("")
            add(f"### [{sev.upper()}] {atitle}")
            meta = _alert_meta_line(alert)
            if meta:
                add("")
                add(meta)
            asum = _oneline(alert.get("summary"))
            if asum:
                add("")
                add(asum)
            explain = _oneline(alert.get("explain"))
            if explain:
                add("")
                add("**What this means:** " + explain)
            evidence = _text(alert.get("evidence"))
            if evidence:
                add("")
                add("**Evidence:**")
                add("")
                add(_fenced(evidence))
        if len(alerts) > cap:
            add("")
            add(f"_... and {len(alerts) - cap} more alert(s) not shown. Open Sable for the full list._")

    # Local checks and scans -------------------------------------------------
    add("")
    add("## Local checks and scans")
    add("")
    scans = _as_dicts(report.get("scans"))
    if not scans:
        add("_None recorded in this period._")
    else:
        for scan in scans:
            module = _oneline(scan.get("module")) or "Scan"
            target = _oneline(scan.get("target")) or "this device"
            add("")
            add(f"### {module}: {target}")
            add("")
            s_meta = []
            if _oneline(scan.get("created_at")):
                s_meta.append(f"Checked: {_trunc_date(scan.get('created_at'))}")
            if _oneline(scan.get("summary")):
                s_meta.append(_oneline(scan.get("summary")))
            if s_meta:
                add(" · ".join(s_meta))
                add("")
            findings = _as_dicts(scan.get("findings"))
            if not findings:
                add("No findings recorded.")
                continue
            add("| Severity | Finding | Detail | Next step |")
            add("| --- | --- | --- | --- |")
            cap = 12
            for finding in findings[:cap]:
                add(
                    "| {} | {} | {} | {} |".format(
                        _sev(finding.get("severity")).capitalize(),
                        _cell(finding.get("title")),
                        _cell(finding.get("detail")),
                        _cell(finding.get("advice")),
                    )
                )
            if len(findings) > cap:
                add("")
                add(f"_... and {len(findings) - cap} more finding(s) not shown._")

    # Global threat picture --------------------------------------------------
    add("")
    add("## Global threat picture")
    add("")
    threats = report.get("threats") if isinstance(report.get("threats"), dict) else {}
    days = _to_int(threats.get("days"), 0)
    add(
        f"_Window: latest events from the last {days} day(s), as reported by the public feeds below._"
        if days > 0
        else "_Latest events as reported by the public feeds below._"
    )
    add("")
    add("### Events by severity")
    add("")
    t_counts_raw = (
        threats.get("counts_by_severity")
        if isinstance(threats.get("counts_by_severity"), dict)
        else {}
    )
    if t_counts_raw:
        add("| Severity | Events |")
        add("| --- | ---: |")
        for sev in SEVERITIES:
            add(f"| {sev.capitalize()} | {_to_int(t_counts_raw.get(sev))} |")
    else:
        add("_No events available._")

    add("")
    add("### Top attack-source countries")
    add("")
    countries = _as_dicts(threats.get("top_countries"))
    if countries:
        add(
            "_Observed indicator counts from the SANS Internet Storm Center threat-intel "
            "feed (honeypot and sensor observations, last 7 days). This shows where "
            "abusive hosts were located, not who runs them._"
        )
        add("")
        add("| # | Country | Code | Observed indicators |")
        add("| ---: | --- | --- | ---: |")
        for idx, c in enumerate(countries[:15], start=1):
            add(
                f"| {idx} | {_cell(c.get('name') or c.get('country'))} | "
                f"{_cell(c.get('code'))} | {_to_int(c.get('count'))} |"
            )
    else:
        add("_None recorded._")

    add("")
    add("### Recently added to the CISA KEV catalog")
    add("")
    kev = _as_dicts(threats.get("recent_kev"))
    if kev:
        add("| CVE | Vendor | Product | Added | Ransomware use |")
        add("| --- | --- | --- | --- | --- |")
        for k in kev[:15]:
            rw = "Known" if k.get("ransomware") is True else ("-" if k.get("ransomware") is None else "None known")
            add(
                "| {} | {} | {} | {} | {} |".format(
                    _cell(k.get("cve")),
                    _cell(k.get("vendor")),
                    _cell(k.get("product")),
                    _cell(_trunc_date(k.get("date"))),
                    rw,
                )
            )
        if len(kev) > 15:
            add("")
            add(f"_... and {len(kev) - 15} more KEV entry/entries not shown._")
    else:
        add("_None recorded._")

    add("")
    add("### Top events and news")
    add("")
    events = _as_dicts(threats.get("top_events"))
    if events:
        for ev in events[:20]:
            ev_sev = _sev(ev.get("severity"))
            ev_title = _oneline(ev.get("title")) or "Untitled"
            parts = [f"- **[{ev_sev.upper()}]** {_md_link(ev_title, _oneline(ev.get('url')))}"]
            if _oneline(ev.get("source")):
                parts.append(f"- _{_oneline(ev.get('source'))}_")
            if _oneline(ev.get("published")):
                parts.append(f"- {_trunc_date(ev.get('published'))}")
            add(" ".join(parts))
    else:
        add("_None recorded._")

    add("")
    add("### Feed status")
    add("")
    feeds = _as_dicts(threats.get("feed_status"))
    if feeds:
        add("| Feed | Status | Last updated | Detail |")
        add("| --- | --- | --- | --- |")
        for feed in feeds:
            add(
                "| {} | {} | {} | {} |".format(
                    _cell(feed.get("name")),
                    _cell(feed.get("status")),
                    _cell(_trunc_date(feed.get("last_updated"))),
                    _cell(feed.get("detail")),
                )
            )
    else:
        add("_No feed status recorded._")

    # AI guard ----------------------------------------------------------------
    add("")
    add("## AI guard activity")
    add("")
    guard = report.get("ai_guard") if isinstance(report.get("ai_guard"), dict) else {}
    if guard:
        add("| Checks | Allowed | Flagged | Blocked |")
        add("| ---: | ---: | ---: | ---: |")
        add(
            "| {} | {} | {} | {} |".format(
                _to_int(guard.get("checks")),
                _to_int(guard.get("allowed")),
                _to_int(guard.get("flagged")),
                _to_int(guard.get("blocked")),
            )
        )
        cats = _as_dicts(guard.get("categories"))
        if cats:
            add("")
            add("| Category | Hits |")
            add("| --- | ---: |")
            for cat in cats[:20]:
                add(f"| {_cell(cat.get('name'))} | {_to_int(cat.get('count'))} |")
    else:
        add("_No AI guard activity recorded._")

    # Recommendations -----------------------------------------------------------
    add("")
    add("## Recommendations")
    add("")
    recs = _as_strings(report.get("recommendations"))
    if recs:
        for idx, rec in enumerate(recs, start=1):
            add(f"{idx}. {_oneline(rec)}")
    else:
        add("_None recorded._")

    # Sources -------------------------------------------------------------------
    add("")
    add("## Sources and licences")
    add("")
    sources = _as_dicts(report.get("sources"))
    if sources:
        for idx, src in enumerate(sources, start=1):
            name = _oneline(src.get("name")) or "Source"
            url = _oneline(src.get("url"))
            note = _oneline(src.get("note"))
            entry = f"{idx}. **{name}**"
            if url:
                entry += f" - <{url}>" if " " not in url and ">" not in url else f" - {url}"
            if note:
                entry += f" - {note}"
            add(entry)
    else:
        add("_None recorded._")

    # Limitations ---------------------------------------------------------------
    add("")
    add("## Limitations")
    add("")
    limitations = _as_strings(report.get("limitations")) or list(_DEFAULT_LIMITATIONS)
    for item in limitations:
        add(f"- {_oneline(item)}")

    add("")
    add("---")
    add("")
    add("_Generated by Sable. White-hat use only: scan only your own devices, your own lab, or targets with written permission._")
    add("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# PDF writer: fonts, colours and helpers
# ---------------------------------------------------------------------------

_PAGE_W = 595.28
_PAGE_H = 841.89
_ML = 48.0
_MR = 48.0
_TOP = 790.0
_BOTTOM = 64.0
_BODY_W = _PAGE_W - _ML - _MR


def _rgb(c: tuple[float, float, float]) -> str:
    return f"{c[0]:.3f} {c[1]:.3f} {c[2]:.3f}"


_C_NAVY = (0x10 / 255.0, 0x16 / 255.0, 0x24 / 255.0)
_C_BLUE = (0x6E / 255.0, 0xA8 / 255.0, 0xFF / 255.0)
_C_VIOLET = (0x8B / 255.0, 0x7C / 255.0, 0xF6 / 255.0)
_C_TEXT = (0.07, 0.095, 0.150)
_C_MUTED = (0.355, 0.395, 0.475)
_C_RULE = (0.835, 0.870, 0.925)
_C_HEAD_BG = (0.906, 0.937, 0.992)
_C_ALT_BG = (0.965, 0.973, 0.988)
_C_CODE_BG = (0.945, 0.955, 0.975)
_C_CODE_TEXT = (0.105, 0.225, 0.410)
_C_QUOTE_BAR = _C_BLUE

# Helvetica widths for ASCII 32..126 (AFM units, per 1000 em).
_HELV = (
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556,
    278, 278, 584, 584, 584, 556, 1015,
    667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667,
    778, 722, 667, 611, 722, 667, 944, 667, 667, 611,
    278, 278, 278, 469, 556, 333,
    556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556,
    556, 333, 500, 278, 556, 500, 722, 500, 500, 500,
    334, 260, 334, 584,
)
# Helvetica-Bold widths for ASCII 32..126.
_HELVB = (
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556,
    333, 333, 584, 584, 584, 611, 975,
    722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667,
    778, 722, 667, 611, 722, 667, 944, 667, 667, 611,
    333, 278, 333, 584, 556, 333,
    556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611,
    611, 389, 556, 333, 611, 556, 778, 556, 556, 500,
    389, 280, 389, 584,
)

_FONT_DEFS = (
    ("F1", "Helvetica"),
    ("F2", "Helvetica-Bold"),
    ("F3", "Helvetica-Oblique"),
    ("F4", "Helvetica-BoldOblique"),
    ("F5", "Courier"),
)
_STYLE_FONT = {
    "regular": "F1",
    "bold": "F2",
    "italic": "F3",
    "bolditalic": "F4",
    "code": "F5",
}

_TRANSLATE = {
    "\u2014": "-",      # em dash
    "\u2013": "-",      # en dash
    "\u2212": "-",      # minus sign
    "\u2018": "'",
    "\u2019": "'",
    "\u201c": '"',
    "\u201d": '"',
    "\u2026": "...",
    "\u00a0": " ",
    "\u00b7": "-",
    "\u2192": "->",
    "\u2190": "<-",
    "\u200b": "",
    "\u200c": "",
    "\u200d": "",
    "\ufeff": "",
    "\u2028": " ",
    "\u2029": " ",
    "\t": "    ",
}


def _clean(text: Any) -> str:
    """Map text to characters that WinAnsi (cp1252) can show."""
    if text is None:
        return ""
    s = str(text)
    out: list[str] = []
    for ch in s:
        o = ord(ch)
        if o < 32:
            out.append(" ")
        elif ch in _TRANSLATE:
            out.append(_TRANSLATE[ch])
        elif o > 0xFFFF or o in (0xFE0F, 0xFE0E) or 0xD800 <= o <= 0xDFFF:
            continue
        else:
            try:
                ch.encode("cp1252")
                out.append(ch)
            except UnicodeEncodeError:
                out.append("?")
    return "".join(out)


def _pdf_escape(text: str) -> bytes:
    b = _clean(text).encode("cp1252", "replace")
    return b.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")


def _char_w(code: int, font: str) -> int:
    if font == "F5":
        return 600
    if 32 <= code <= 126:
        return (_HELVB if font in ("F2", "F4") else _HELV)[code - 32]
    return 611 if font in ("F2", "F4") else 556


def _style_size(style: str, size: float) -> float:
    return size * 0.92 if style == "code" else size


def _run_w(text: str, style: str, size: float) -> float:
    font = _STYLE_FONT.get(style, "F1")
    sz = _style_size(style, size)
    return sum(_char_w(ord(c), font) for c in text) * sz / 1000.0


def _runs_w(runs: Iterable[tuple[str, str]], size: float) -> float:
    return sum(_run_w(t, s, size) for t, s in runs)


def _text_w(text: str, font: str, size: float) -> float:
    return sum(_char_w(ord(c), font) for c in _clean(text)) * size / 1000.0


def _fit_text(text: str, font: str, size: float, max_w: float) -> str:
    s = _clean(text)
    if _text_w(s, font, size) <= max_w:
        return s
    while s and _text_w(s + "...", font, size) > max_w:
        s = s[:-1]
    return s.rstrip() + "..."


def _rect_op(x: float, y: float, w: float, h: float, color: tuple[float, float, float]) -> bytes:
    return f"{_rgb(color)} rg {x:.2f} {y:.2f} {w:.2f} {h:.2f} re f\n".encode("ascii")


def _line_op(
    x1: float,
    y1: float,
    x2: float,
    y2: float,
    color: tuple[float, float, float],
    width: float = 0.6,
) -> bytes:
    return (
        f"{_rgb(color)} RG {width:.2f} w {x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S\n"
    ).encode("ascii")


def _text_op(
    x: float, y: float, text: str, font: str, size: float, color: tuple[float, float, float]
) -> bytes:
    raw = _pdf_escape(text)
    if not raw:
        return b""
    return (
        b"BT /"
        + font.encode("ascii")
        + f" {size:.2f} Tf ".encode("ascii")
        + _rgb(color).encode("ascii")
        + f" rg 1 0 0 1 {x:.2f} {y:.2f} Tm (".encode("ascii")
        + raw
        + b") Tj ET\n"
    )


# ---------------------------------------------------------------------------
# PDF writer: inline styles and line wrapping
# ---------------------------------------------------------------------------

_INLINE_RE = re.compile(
    r"(?P<ticks>`{1,2})(?P<ctext>[^`\n]+?)(?P=ticks)"
    r"|\*\*\*(?P<bi>[^*\n]+)\*\*\*"
    r"|\*\*(?P<b>[^*\n]+)\*\*"
    r"|\*(?P<i>[^*\s][^*\n]*)\*"
    r"|(?<![A-Za-z0-9])_(?P<u>[^_\n]+?)_(?![A-Za-z0-9])"
)


def _inline_runs(text: str, base: str = "regular") -> list[tuple[str, str]]:
    """Split inline Markdown into (text, style) runs.

    Styles: regular, bold, italic, bolditalic, code.
    """
    runs: list[tuple[str, str]] = []
    pos = 0
    for m in _INLINE_RE.finditer(text):
        if m.start() > pos:
            runs.append((text[pos:m.start()], base))
        if m.group("ctext") is not None:
            runs.append((m.group("ctext"), "code"))
        elif m.group("bi") is not None:
            runs.append((m.group("bi"), "bolditalic"))
        elif m.group("b") is not None:
            runs.append((m.group("b"), "bold"))
        elif m.group("i") is not None:
            runs.append((m.group("i"), "italic"))
        else:
            runs.append((m.group("u"), "italic"))
        pos = m.end()
    if pos < len(text):
        runs.append((text[pos:], base))
    return [(t, s) for t, s in runs if t]


def _merge_runs(runs: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for text, style in runs:
        if not text:
            continue
        if out and out[-1][1] == style:
            out[-1] = (out[-1][0] + text, style)
        else:
            out.append((text, style))
    return out


def _split_word(
    word: list[tuple[str, str]], max_w: float, size: float
) -> list[tuple[list[tuple[str, str]], float]]:
    """Break a single word into chunks that each fit in max_w."""
    chunks: list[tuple[list[tuple[str, str]], float]] = []
    cur: list[tuple[str, str]] = []
    cur_w = 0.0
    for text, style in word:
        font = _STYLE_FONT.get(style, "F1")
        sz = _style_size(style, size)
        buf = ""
        for ch in text:
            cw = _char_w(ord(ch), font) * sz / 1000.0
            if cur_w + cw > max_w and (cur or buf):
                if buf:
                    cur.append((buf, style))
                    buf = ""
                chunks.append((_merge_runs(cur), cur_w))
                cur = []
                cur_w = 0.0
            buf += ch
            cur_w += cw
        if buf:
            cur.append((buf, style))
    if cur or not chunks:
        chunks.append((_merge_runs(cur), cur_w))
    return chunks


def _wrap_runs(
    runs: list[tuple[str, str]], max_w: float, size: float
) -> list[list[tuple[str, str]]]:
    """Greedy word wrap of styled runs. Returns a list of lines (each a run list)."""
    max_w = max(max_w, 8.0)
    items: list[tuple[str, Any]] = []
    cur: list[tuple[str, str]] = []
    for text, style in runs:
        for part in re.split(r"(\s+)", _clean(text)):
            if not part:
                continue
            if part.isspace():
                if cur:
                    items.append(("w", _merge_runs(cur)))
                    cur = []
                if items and items[-1][0] != "s":
                    items.append(("s", None))
            else:
                if cur and cur[-1][1] == style:
                    cur[-1] = (cur[-1][0] + part, style)
                else:
                    cur.append((part, style))
    if cur:
        items.append(("w", _merge_runs(cur)))

    lines: list[list[tuple[str, str]]] = []
    line: list[tuple[str, str]] = []
    line_w = 0.0
    pending_space = False
    space_w = _run_w(" ", "regular", size)

    for kind, word in items:
        if kind == "s":
            if line:
                pending_space = True
            continue
        ww = _runs_w(word, size)
        if line and line_w + (space_w if pending_space else 0.0) + ww <= max_w:
            if pending_space:
                line.append((" ", "regular"))
                line_w += space_w
            line.extend(word)
            line_w += ww
            pending_space = False
            continue
        if line:
            lines.append(_merge_runs(line))
            line = []
            line_w = 0.0
            pending_space = False
        if ww <= max_w:
            line = list(word)
            line_w = ww
            continue
        chunks = _split_word(word, max_w, size)
        for ch_runs, _cw in chunks[:-1]:
            if ch_runs:
                lines.append(ch_runs)
        last_runs, last_w = chunks[-1]
        line = list(last_runs)
        line_w = last_w
    if line or not lines:
        lines.append(_merge_runs(line) if line else [])
    return lines


def _is_hr(stripped: str) -> bool:
    s = stripped.replace(" ", "")
    return len(s) >= 3 and (set(s) == {"-"} or set(s) == {"*"} or set(s) == {"_"})


def _split_table_row(line: str) -> list[str]:
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|") and not s.endswith("\\|"):
        s = s[:-1]
    cells = re.split(r"(?<!\\)\|", s)
    return [c.strip().replace("\\|", "|") for c in cells]


def _looks_like_table_sep(line: str) -> bool:
    s = line.strip()
    if not s or "-" not in s:
        return False
    if "|" not in s:
        return False
    cells = _split_table_row(s)
    if not cells:
        return False
    for cell in cells:
        if not re.match(r"^:?-{1,}:?$", cell.strip()):
            return False
    return True


def _col_widths(needed: list[float], avail: float, minimum: float = 26.0) -> list[float]:
    n = len(needed)
    if n == 0:
        return []
    w = [max(minimum, x) for x in needed]
    total = sum(w)
    if total <= avail:
        extra = avail - total
        return [x + extra * x / total for x in w]
    for _ in range(80):
        total = sum(w)
        if total <= avail + 0.01:
            break
        excess = total - avail
        shrinkable = sum(x - minimum for x in w)
        if shrinkable <= 0.01:
            break
        w = [
            max(minimum, x - excess * ((x - minimum) / shrinkable)) if x > minimum else x
            for x in w
        ]
    total = sum(w)
    if total > avail:
        w = [x * avail / total for x in w]
    return w


# ---------------------------------------------------------------------------
# PDF writer: layout engine
# ---------------------------------------------------------------------------


class _PdfBuilder:
    def __init__(self, title: str):
        self.title = _oneline(title) or "Sable Security Report"
        self.pages: list[list[bytes]] = []
        self.y = _TOP
        self.new_page()

    # -- low level ---------------------------------------------------------
    def new_page(self) -> None:
        self.pages.append([])
        self.y = _TOP

    def _op(self, data: bytes) -> None:
        if data:
            self.pages[-1].append(data)

    def rect(self, x: float, y: float, w: float, h: float, color: tuple[float, float, float]) -> None:
        self._op(_rect_op(x, y, w, h, color))

    def line(
        self,
        x1: float,
        y1: float,
        x2: float,
        y2: float,
        color: tuple[float, float, float],
        width: float = 0.6,
    ) -> None:
        self._op(_line_op(x1, y1, x2, y2, color, width))

    def text(
        self, x: float, y: float, s: str, font: str, size: float, color: tuple[float, float, float]
    ) -> None:
        self._op(_text_op(x, y, s, font, size, color))

    def ensure(self, height: float) -> bool:
        if self.y - height < _BOTTOM:
            self.new_page()
            return True
        return False

    def space(self, height: float) -> None:
        self.y = max(_BOTTOM, self.y - height)

    def draw_runs(
        self,
        x: float,
        baseline: float,
        runs: list[tuple[str, str]],
        size: float,
        color: tuple[float, float, float] = _C_TEXT,
    ) -> None:
        cx = x
        for text, style in runs:
            font = _STYLE_FONT.get(style, "F1")
            sz = _style_size(style, size)
            col = _C_CODE_TEXT if style == "code" else color
            self.text(cx, baseline, text, font, sz, col)
            cx += _run_w(text, style, size)

    def _flow(
        self,
        runs: list[tuple[str, str]],
        size: float,
        leading: float,
        x: float,
        width: float,
        color: tuple[float, float, float] = _C_TEXT,
        align: str = "left",
    ) -> None:
        for ln in _wrap_runs(runs, width, size):
            if self.y - leading < _BOTTOM:
                self.new_page()
            self.y -= leading
            base = self.y + (leading - size) / 2.0 + size * 0.21
            lw = _runs_w(ln, size)
            lx = x
            if align == "right":
                lx = x + width - lw
            elif align == "center":
                lx = x + (width - lw) / 2.0
            self.draw_runs(lx, base, ln, size, color)

    # -- block renderers ---------------------------------------------------
    def render_heading(self, level: int, text: str) -> None:
        level = max(1, min(level, 4))
        sizes = {1: 19.0, 2: 14.0, 3: 11.2, 4: 10.0}
        leads = {1: 23.0, 2: 18.0, 3: 14.4, 4: 13.2}
        before = {1: 0.0, 2: 11.0, 3: 8.0, 4: 6.0}
        after = {1: 6.0, 2: 3.0, 3: 2.0, 4: 1.0}
        size, lead = sizes[level], leads[level]
        runs = _inline_runs(_clean(text), "bold")
        wrapped = _wrap_runs(runs, _BODY_W, size)
        if self.y < _TOP:
            self.y = max(_BOTTOM, self.y - before[level])
        need = len(wrapped) * lead + 34.0 + (10.0 if level == 1 else 4.0)
        if self.y - need < _BOTTOM:
            self.new_page()
        color = _C_NAVY if level <= 2 else _C_TEXT
        for ln in wrapped:
            if self.y - lead < _BOTTOM:
                self.new_page()
            self.y -= lead
            base = self.y + (lead - size) / 2.0 + size * 0.21
            self.draw_runs(_ML, base, ln, size, color)
        if level == 1:
            self.rect(_ML, self.y - 7.0, 54.0, 3.0, _C_BLUE)
            self.rect(_ML + 57.0, self.y - 7.0, 22.0, 3.0, _C_VIOLET)
            self.y -= 12.0
        elif level == 2:
            self.line(_ML, self.y - 4.0, _PAGE_W - _MR, self.y - 4.0, _C_RULE, 0.7)
            self.y -= 7.0
        else:
            self.y -= after[level]

    def render_paragraph(self, text: str) -> None:
        runs = _inline_runs(_clean(text), "regular")
        self._flow(runs, 9.8, 13.8, _ML, _BODY_W)
        self.space(5.5)

    def render_code(self, code_lines: list[str]) -> None:
        size, lead = 8.2, 10.4
        max_chars = max(10, int((_BODY_W - 16.0) / (600 * size / 1000.0)))
        if not code_lines:
            code_lines = [""]
        wrapped: list[str] = []
        for raw in code_lines:
            s = _clean(raw.rstrip("\n").replace("\t", "    "))
            if not s:
                wrapped.append("")
                continue
            if len(s) > 4000:
                s = s[:4000]
            while len(s) > max_chars:
                wrapped.append(s[:max_chars])
                s = s[max_chars:]
            wrapped.append(s)
        if len(wrapped) > 600:
            wrapped = wrapped[:600] + ["... (truncated)"]
        for ln in [""] + wrapped + [""]:
            if self.y - lead < _BOTTOM:
                self.new_page()
            self.y -= lead
            self.rect(_ML, self.y, _BODY_W, lead, _C_CODE_BG)
            base = self.y + (lead - size) / 2.0 + size * 0.21
            self.text(_ML + 8.0, base, ln, "F5", size, _C_CODE_TEXT)
        self.space(7.0)

    def render_hr(self) -> None:
        self.space(4.0)
        if self.y - 10.0 < _BOTTOM:
            self.new_page()
        self.line(_ML, self.y - 4.0, _PAGE_W - _MR, self.y - 4.0, _C_RULE, 0.8)
        self.y -= 10.0

    def render_quote(self, quote_lines: list[str]) -> None:
        text = " ".join(l.strip() for l in quote_lines if l.strip())
        runs = _inline_runs(_clean(text), "italic")
        size, lead = 9.6, 13.6
        x = _ML + 14.0
        width = _BODY_W - 14.0
        for ln in _wrap_runs(runs, width, size):
            if self.y - lead < _BOTTOM:
                self.new_page()
            self.y -= lead
            base = self.y + (lead - size) / 2.0 + size * 0.21
            self.rect(_ML + 2.0, self.y + 1.0, 2.6, lead - 2.0, _C_QUOTE_BAR)
            self.draw_runs(x, base, ln, size, _C_MUTED)
        self.space(6.0)

    def render_list_item(self, text: str, level: int = 0, marker: str = "\u2022") -> None:
        size, lead = 9.8, 13.6
        level = max(0, min(level, 3))
        indent = _ML + level * 16.0
        hang = 20.0 if len(marker) <= 1 else 24.0
        runs = _inline_runs(_clean(text), "regular")
        wrapped = _wrap_runs(runs, _BODY_W - (indent - _ML) - hang, size)
        for k, ln in enumerate(wrapped):
            if self.y - lead < _BOTTOM:
                self.new_page()
            self.y -= lead
            base = self.y + (lead - size) / 2.0 + size * 0.21
            if k == 0:
                self.text(indent, base, marker, "F1", size, _C_MUTED)
            self.draw_runs(indent + hang, base, ln, size, _C_TEXT)
        self.space(1.8)

    # -- tables ------------------------------------------------------------
    def _draw_table_chunk(
        self,
        cell_lists: list[list[list[tuple[str, str]]]],
        start: int,
        count: int,
        widths: list[float],
        aligns: list[str],
        size: float,
        lead: float,
        padx: float,
        pady: float,
        bg: tuple[float, float, float] | None,
        header: bool = False,
    ) -> None:
        row_h = count * lead + 2.0 * pady
        top = self.y
        if bg is not None:
            self.rect(_ML, top - row_h, _BODY_W, row_h, bg)
        if header:
            self.line(_ML, top, _ML + _BODY_W, top, _C_RULE, 0.7)
        cx = _ML
        for c, width in enumerate(widths):
            inner = width - 2.0 * padx
            lines = cell_lists[c]
            for k in range(count):
                li = start + k
                if li >= len(lines):
                    break
                ln = lines[li]
                bottom = top - pady - (k + 1) * lead
                base = bottom + (lead - size) / 2.0 + size * 0.21
                lw = _runs_w(ln, size)
                if aligns[c] == "right":
                    lx = cx + padx + inner - lw
                elif aligns[c] == "center":
                    lx = cx + padx + (inner - lw) / 2.0
                else:
                    lx = cx + padx
                self.draw_runs(lx, base, ln, size, _C_NAVY if header else _C_TEXT)
            cx += width
        for c in range(1, len(widths)):
            vx = _ML + sum(widths[:c])
            self.line(vx, top, vx, top - row_h, _C_RULE, 0.4)
        self.line(_ML, top - row_h, _ML + _BODY_W, top - row_h, _C_RULE, 0.6)
        self.y = top - row_h

    def render_table(self, table_lines: list[str]) -> None:
        rows = [_split_table_row(l) for l in table_lines]
        if len(rows) < 3:
            # Not enough rows for a real table: render as plain paragraphs.
            for line in table_lines:
                self.render_paragraph(line.strip())
            return
        sep = rows[1]
        header = rows[0]
        body = rows[2:]
        ncols = max([len(header), len(sep)] + [len(r) for r in body])
        if ncols <= 0:
            return
        aligns: list[str] = []
        for c in range(ncols):
            cell = (sep[c] if c < len(sep) else "").strip()
            left = cell.startswith(":")
            right = cell.endswith(":")
            aligns.append("center" if (left and right) else "right" if right else "left")
        header = header + [""] * (ncols - len(header))
        body = [r + [""] * (ncols - len(r)) for r in body]
        size, lead, padx, pady = 8.2, 10.6, 4.2, 3.4

        needed: list[float] = []
        for c in range(ncols):
            mx = 0.0
            for cell in [header[c]] + [r[c] for r in body[:60]]:
                rr = _inline_runs(_clean(cell), "regular")
                mx = max(mx, _runs_w(rr, size))
            hw = _runs_w(_inline_runs(_clean(header[c]), "bold"), size)
            needed.append(min(max(mx, hw) + 2.0 * padx, _BODY_W * 0.55))
        widths = _col_widths(needed, _BODY_W, minimum=28.0)

        def cell_lines(row: list[str], base: str) -> list[list[list[tuple[str, str]]]]:
            out = []
            for c in range(ncols):
                inner = max(widths[c] - 2.0 * padx, 8.0)
                out.append(_wrap_runs(_inline_runs(_clean(row[c]), base), inner, size))
            return out

        header_cells = cell_lines(header, "bold")
        cap = 8
        header_lines = max(len(cl) for cl in header_cells)
        if header_lines > cap:
            for cl in header_cells:
                if len(cl) > cap:
                    del cl[cap:]
                    cl[-1] = cl[-1] + [("...", "bold")]
            header_lines = cap

        def draw_header() -> None:
            self._draw_table_chunk(
                header_cells, 0, header_lines, widths, aligns, size, lead, padx, pady,
                _C_HEAD_BG, header=True,
            )

        # Keep the header with at least one body row when possible.
        if self.y - (header_lines * lead + 2.0 * pady * 2 + lead) < _BOTTOM:
            self.new_page()
        draw_header()

        for r_i, row in enumerate(body):
            cl = cell_lines(row, "regular")
            total = max(len(x) for x in cl)
            idx = 0
            cont = False
            while idx < total:
                avail = int((self.y - _BOTTOM - 2.0 * pady) // lead)
                if avail < 1:
                    self.new_page()
                    draw_header()
                    continue
                take = min(avail, total - idx)
                bg = _C_ALT_BG if (r_i % 2 == 1 and not cont) else None
                self._draw_table_chunk(cl, idx, take, widths, aligns, size, lead, padx, pady, bg)
                idx += take
                if idx < total:
                    self.new_page()
                    draw_header()
                cont = True
        self.line(_ML, self.y, _ML + _BODY_W, self.y, _C_RULE, 0.7)
        self.space(8.0)

    # -- final assembly ----------------------------------------------------
    def finish(self) -> bytes:
        total = len(self.pages)
        final_pages: list[bytes] = []
        for i, body_ops in enumerate(self.pages, start=1):
            ops = bytearray()
            ops += _rect_op(0.0, _PAGE_H - 10.0, _PAGE_W, 10.0, _C_NAVY)
            ops += _rect_op(0.0, _PAGE_H - 12.0, 148.0, 2.0, _C_BLUE)
            ops += _rect_op(148.0, _PAGE_H - 12.0, 92.0, 2.0, _C_VIOLET)
            htitle = _fit_text(self.title, "F1", 8.0, 360.0)
            ops += _text_op(_ML, 814.0, htitle, "F1", 8.0, _C_MUTED)
            pg = f"Page {i} of {total}"
            ops += _text_op(_PAGE_W - _MR - _text_w(pg, "F1", 8.0), 814.0, pg, "F1", 8.0, _C_MUTED)
            ops += _line_op(_ML, 806.0, _PAGE_W - _MR, 806.0, _C_RULE, 0.6)
            ops += _line_op(_ML, 48.0, _PAGE_W - _MR, 48.0, _C_RULE, 0.6)
            ops += _text_op(
                _ML, 38.0,
                "White-hat use only - scan only your own devices or targets with written permission.",
                "F1", 7.0, _C_MUTED,
            )
            pg2 = f"Sable - Page {i} of {total}"
            ops += _text_op(
                _PAGE_W - _MR - _text_w(pg2, "F1", 7.0), 38.0, pg2, "F1", 7.0, _C_MUTED
            )
            ops += b"".join(body_ops)
            final_pages.append(bytes(ops))

        objects: list[bytes] = []
        # 1 catalog, 2 pages, 3..7 fonts, 8 info, then page/content pairs.
        kids = " ".join(f"{9 + 2 * i} 0 R" for i in range(total))
        objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
        objects.append(f"<< /Type /Pages /Kids [{kids}] /Count {total} >>".encode("ascii"))
        for _name, base in _FONT_DEFS:
            objects.append(
                f"<< /Type /Font /Subtype /Type1 /BaseFont /{base} /Encoding /WinAnsiEncoding >>".encode("ascii")
            )
        info_title = _pdf_escape(self.title)
        objects.append(
            b"<< /Title (" + info_title + b") /Producer (Sable) /Creator (Sable local security desk) >>"
        )
        font_res = " ".join(f"/{name} {3 + idx} 0 R" for idx, (name, _b) in enumerate(_FONT_DEFS))
        resources = f"<< /Font << {font_res} >> >>"
        for i, ops in enumerate(final_pages):
            compressed = zlib.compress(ops, 9)
            page_num = 9 + 2 * i
            content_num = page_num + 1
            objects.append(
                (
                    f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {_PAGE_W:.2f} {_PAGE_H:.2f}] "
                    f"/Resources {resources} /Contents {content_num} 0 R >>"
                ).encode("ascii")
            )
            objects.append(
                b"<< /Length " + str(len(compressed)).encode("ascii")
                + b" /Filter /FlateDecode >>\nstream\n" + compressed + b"\nendstream"
            )

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: list[int] = []
        for num, obj in enumerate(objects, start=1):
            offsets.append(len(out))
            out += f"{num} 0 obj\n".encode("ascii") + obj + b"\nendobj\n"
        xref_pos = len(out)
        count = len(objects) + 1
        out += f"xref\n0 {count}\n".encode("ascii")
        out += b"0000000000 65535 f \n"
        for off in offsets:
            out += f"{off:010d} 00000 n \n".encode("ascii")
        out += (
            f"trailer\n<< /Size {count} /Root 1 0 R /Info 8 0 R >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
        return bytes(out)


def markdown_to_pdf(md: str, title: str = "Sable Security Report") -> bytes:
    """Render a Markdown string to PDF bytes (A4, pure standard library)."""
    text = (md or "").replace("\r\n", "\n").replace("\r", "\n").lstrip("\ufeff")
    if not text.strip():
        text = f"# {_oneline(title) or 'Sable Security Report'}\n"
    builder = _PdfBuilder(title)
    lines = text.split("\n")
    i = 0
    n = len(lines)
    while i < n:
        raw = lines[i]
        stripped = raw.strip()
        if not stripped:
            i += 1
            continue
        # Fenced code blocks (closing fence must be at least as long as the opener)
        fm = re.match(r"^(`{3,}|~{3,})(.*)$", stripped)
        if fm and not (fm.group(1)[0] == "`" and "`" in fm.group(2)):
            opener = fm.group(1)
            close_re = re.compile(r"^" + re.escape(opener[0]) + r"{" + str(len(opener)) + r",}\s*$")
            i += 1
            code_lines: list[str] = []
            while i < n:
                if close_re.match(lines[i].strip()):
                    i += 1
                    break
                code_lines.append(lines[i])
                i += 1
            builder.render_code(code_lines)
            continue
        # Horizontal rule
        if _is_hr(stripped):
            builder.render_hr()
            i += 1
            continue
        # Heading
        m = re.match(r"^(#{1,6})\s+(.*)$", stripped)
        if m:
            builder.render_heading(len(m.group(1)), m.group(2).strip())
            i += 1
            continue
        # Table
        if stripped.startswith("|") and i + 1 < n and _looks_like_table_sep(lines[i + 1]):
            tlines = []
            while i < n and lines[i].strip().startswith("|"):
                tlines.append(lines[i])
                i += 1
            builder.render_table(tlines)
            continue
        # Block quote
        if stripped.startswith(">"):
            quote: list[str] = []
            while i < n and lines[i].strip().startswith(">"):
                quote.append(re.sub(r"^\s*>\s?", "", lines[i]))
                i += 1
            builder.render_quote(quote)
            continue
        # Bullet list item
        m = re.match(r"^(\s*)([-*+])\s+(.*)$", raw)
        if m:
            indent = len(m.group(1).replace("\t", "  "))
            builder.render_list_item(m.group(3).strip(), level=indent // 2, marker="\u2022")
            i += 1
            continue
        # Numbered list item
        m = re.match(r"^(\s*)(\d+)[.)]\s+(.*)$", raw)
        if m:
            indent = len(m.group(1).replace("\t", "  "))
            builder.render_list_item(
                m.group(3).strip(), level=indent // 2, marker=f"{m.group(2)}."
            )
            i += 1
            continue
        # Paragraph: gather plain continuation lines
        para = [stripped]
        i += 1
        while i < n:
            nxt = lines[i]
            ns = nxt.strip()
            if not ns:
                break
            if ns.startswith(("```", "~~~", ">", "|")):
                break
            if re.match(r"^#{1,6}\s+", ns) or _is_hr(ns):
                break
            if re.match(r"^\s*([-*+]|\d+[.)])\s+", nxt):
                break
            para.append(ns)
            i += 1
        builder.render_paragraph(" ".join(para))
    return builder.finish()
