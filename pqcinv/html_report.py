"""Self-contained HTML report (report.html).

The body is report.md rendered by a small, closed Markdown renderer that understands exactly what
``output.build_report`` emits (ATX headings, pipe tables, ``- `` lists, paragraphs, ``**bold**``, ``code``, ``<br>`` in
table cells). Every character is HTML-escaped *before* the inline rules run, so the only tags in the document are the
renderer's own; a hostile file name or certificate subject stays text. On top come a priority summary and a
filterable, sortable table of all findings.

Nothing is loaded from anywhere: CSS and JavaScript are inline and a Content-Security-Policy admits only those two
blocks by their SHA-256 hash.
"""
import base64
import hashlib
import html
import re

from . import __version__
from .sarif import _clean
from .output import PRIO_DE, _st, asset_name, one_line, translator

CSS = """
:root{color-scheme:light dark;--bg:#fff;--fg:#1b1f24;--muted:#57606a;--line:#d0d7de;--head:#f6f8fa;--code:#eff1f3;--link:#0969da;
--p1:#b42318;--p2:#c4320a;--p3:#a15c07;--p4:#475467;--ok:#067647}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--muted:#9198a1;--line:#30363d;--head:#161b22;
--code:#1f2630;--link:#4493f8;--p1:#ff7b72;--p2:#ffa657;--p3:#e3b341;--p4:#9198a1;--ok:#56d364}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,
"Helvetica Neue",Arial,sans-serif;font-feature-settings:"calt" 0}
header,main,nav,footer{max-width:1400px;margin:0 auto;padding:0 16px}
header{padding-top:24px}
h1{font-size:1.6em;margin:0 0 8px}
h2{font-size:1.3em;margin:32px 0 8px;padding-bottom:4px;border-bottom:1px solid var(--line)}
h3{font-size:1.1em;margin:20px 0 6px}
a{color:var(--link)}
code{font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--code);padding:1px 4px;
border-radius:4px;overflow-wrap:anywhere}
.table-wrap{overflow-x:auto;margin:8px 0}
table{border-collapse:collapse;font-size:13px;min-width:40%}
th,td{border:1px solid var(--line);padding:4px 8px;text-align:left;vertical-align:top}
th{background:var(--head)}
#findings-table{width:100%}
#findings-table td:nth-child(4){min-width:10em;max-width:22em}
#findings-table td:nth-child(5){min-width:22em}
#findings-table td:nth-child(7){min-width:14em}
nav ol{columns:2;margin:8px 0 0;padding-left:20px}
.cards{display:flex;flex-wrap:wrap;gap:8px;list-style:none;padding:0;margin:16px 0}
.card{border:1px solid var(--line);border-left-width:6px;border-radius:6px;padding:8px 14px;min-width:120px}
.card .n{display:block;font-size:1.6em;font-weight:600}
.p1{border-left-color:var(--p1)}.p2{border-left-color:var(--p2)}.p3{border-left-color:var(--p3)}
.p4{border-left-color:var(--p4)}.p0{border-left-color:var(--ok)}
.badge{font-weight:600;white-space:nowrap}
.badge.p1{color:var(--p1)}.badge.p2{color:var(--p2)}.badge.p3{color:var(--p3)}.badge.p4{color:var(--p4)}
.badge.p0{color:var(--ok)}
.controls{display:flex;flex-wrap:wrap;gap:12px;align-items:center;margin:8px 0}
.controls input,.controls select{font:inherit;color:inherit;background:var(--bg);border:1px solid var(--line);
border-radius:4px;padding:3px 6px}
th button{all:unset;cursor:pointer}
th:not([aria-sort]) button::after{content:" \\2195";opacity:.45}
th button:focus-visible{outline:2px solid var(--link)}
th[aria-sort=ascending] button::after{content:" \\25B2"}
th[aria-sort=descending] button::after{content:" \\25BC"}
.muted,footer{color:var(--muted)}
footer{margin:32px auto;font-size:12px}
.print-note{display:none}
@page{size:A4 landscape;margin:10mm}
@media print{.controls,nav,th button::after{display:none}body{font-size:9px}.table-wrap{overflow:visible}
table{width:100%;table-layout:fixed}th,td{overflow-wrap:anywhere;padding:2px 4px}
#findings-table td{min-width:0;max-width:none}.print-note:not([hidden]){display:block;font-weight:600}}
"""

JS = """
(function () {
  var table = document.getElementById("findings-table");
  var controls = document.getElementById("findings-controls");
  if (!table || !controls) { return; }
  var body = table.tBodies[0];
  var rows = Array.prototype.slice.call(body.rows);
  var prio = document.getElementById("f-prio");
  var text = document.getElementById("f-text");
  var count = document.getElementById("f-count");
  var template = count.getAttribute("data-template");
  var note = document.getElementById("f-print");
  controls.hidden = false;
  function apply() {
    var p = prio.value, q = text.value.toLowerCase(), shown = 0;
    rows.forEach(function (r) {
      var ok = (!p || r.getAttribute("data-prio") === p) && (!q || r.textContent.toLowerCase().indexOf(q) >= 0);
      r.hidden = !ok;
      if (ok) { shown += 1; }
    });
    count.textContent = template.replace("%s", shown).replace("%s", rows.length);
    note.hidden = shown === rows.length;
    note.textContent = count.textContent + (p ? " | " + prio.options[prio.selectedIndex].text : "") +
      (q ? " | \u201c" + text.value + "\u201d" : "");
  }
  prio.addEventListener("change", apply);
  text.addEventListener("input", apply);
  var heads = Array.prototype.slice.call(table.tHead.rows[0].cells);
  heads.forEach(function (th, i) {
    var b = th.querySelector("button");
    b.addEventListener("click", function () {
      var dir = th.getAttribute("aria-sort") === "ascending" ? -1 : 1;
      heads.forEach(function (h) { h.removeAttribute("aria-sort"); });
      th.setAttribute("aria-sort", dir === 1 ? "ascending" : "descending");
      rows.sort(function (a, b) {
        var x = a.cells[i].getAttribute("data-sort") || a.cells[i].textContent;
        var y = b.cells[i].getAttribute("data-sort") || b.cells[i].textContent;
        return x.localeCompare(y, undefined, {numeric: true}) * dir;
      });
      rows.forEach(function (r) { body.appendChild(r); });
    });
  });
  apply();
}());
"""


def _hash(s):
    return "'sha256-%s'" % base64.b64encode(hashlib.sha256(s.encode("utf-8")).digest()).decode("ascii")


CSP = ("default-src 'none'; style-src %s; script-src %s; img-src 'none'; base-uri 'none'; form-action 'none'"
       % (_hash(CSS), _hash(JS)))


def esc(s):
    """HTML-escape any value (also quotes); surrogate-escaped bytes of non-UTF-8 names become U+FFFD."""
    return html.escape(_clean(s), quote=True)


# ------------------------------------------------------------------------------------------- Markdown subset
_BOLD = re.compile(r"\*\*(.+?)\*\*")
_SEP = re.compile(r"\|(?:-{3,}\|)+")
_CELL = re.compile(r"(?<!\\)\|")


def inline(s):
    """Inline Markdown of the report: `code`, **bold**, <br>. Escapes first; inserts only its own tags."""
    parts = s.split("`")
    if len(parts) % 2 == 0:                 # unbalanced backtick: the last one is literal
        parts[-2:] = [parts[-2] + "`" + parts[-1]]
    out = []
    for i, p in enumerate(parts):
        if i % 2:
            out.append("<code>%s</code>" % esc(p))
        else:
            e = _BOLD.sub(r"<strong>\1</strong>", esc(p))
            out.append(e.replace("&lt;br&gt;", "<br>"))
    return "".join(out)


def _cells(line):
    return [c.strip().replace("\\|", "|") for c in _CELL.split(line.strip()[1:-1])]


def markdown(md):
    """report.md -> (HTML fragment, [(level, id, heading html)])."""
    out, toc = [], []
    lines = [one_line(x) for x in md.split("\n")]
    i = 0
    while i < len(lines):
        line = lines[i]
        s = line.strip()
        m = re.match(r"(#{1,3}) (.*)", s)
        if m:
            level, hid = len(m.group(1)), "s%d" % (len(toc) + 1)
            h = inline(m.group(2).strip())
            toc.append((level, hid, h))
            out.append('<h%d id="%s">%s</h%d>' % (level, hid, h, level))
            i += 1
        elif s.startswith("|") and s.endswith("|") and len(s) > 1:
            block = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                block.append(lines[i].strip())
                i += 1
            head, body = block[0], [b for b in block[1:] if not _SEP.fullmatch(b)]
            out.append('<div class="table-wrap"><table><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div>' % (
                "".join("<th>%s</th>" % inline(c) for c in _cells(head)),
                "".join("<tr>%s</tr>" % "".join("<td>%s</td>" % inline(c) for c in _cells(r)) for r in body)))
        elif s.startswith("- "):
            items = []
            while i < len(lines) and lines[i].strip().startswith("- "):
                items.append("<li>%s</li>" % inline(lines[i].strip()[2:]))
                i += 1
            out.append("<ul>%s</ul>" % "".join(items))
        elif s:
            out.append("<p>%s</p>" % inline(s))
            i += 1
        else:
            i += 1
    return "\n".join(out), toc


# ------------------------------------------------------------------------------------------- document
def _cards(ctx, t):
    counts = {}
    for a in ctx.inv.assets:
        counts[a.get("priority", 0)] = counts.get(a.get("priority", 0), 0) + 1
    return '<ul class="cards">%s</ul>' % "".join(
        '<li class="card p%d"><span class="n">%d</span><span class="l">%s</span></li>'
        % (p, counts.get(p, 0), esc(t.text(PRIO_DE[p]))) for p in (1, 2, 3, 4, 0))


STATUS_ORDER = {"broken": 1, "vulnerable": 2, "legacy": 3, "unknown": 4, "hybrid": 5, "safe": 6}


def _findings(ctx, t, sec_id):
    cols = [t("Prioritaet"), "Status", t("Art"), t("Name"), t("Pfad"), t("Algorithmen"), t("Begruendung"),
            t("Hinweise")]
    assets = sorted(ctx.inv.assets, key=lambda a: (a.get("priority") or 9, a["kind"], a.get("path") or "", a["name"]))
    rows = []
    for a in assets:
        p = a.get("priority") or 0
        path = a.get("path") or ""
        rows.append('<tr data-prio="%d"><td data-sort="%d"><span class="badge p%d">%s</span></td><td data-sort="%d">%s</td>'
                    '<td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>' % (
                        p, p or 9, p, esc(t.text(PRIO_DE.get(p, ""))), STATUS_ORDER.get(a.get("status"), 9),
                        esc(_st(a.get("status"), t)), esc(a["kind"]),
                        esc(asset_name(a, t)), "<code>%s</code>" % esc(path) if path else "",
                        esc(", ".join(a.get("algorithms", []))), esc(t.text(a.get("priority_reason", ""))),
                        esc(t.join(a.get("flags", [])))))
    options = "".join('<option value="%d">%s</option>' % (p, esc(t.text(PRIO_DE[p]))) for p in (1, 2, 3, 4, 0))
    return "\n".join([
        '<h2 id="%s">%s</h2>' % (sec_id, esc(t("Alle Fundstellen"))),
        '<p>%s</p>' % esc(t("Jede Fundstelle des Scans (wie findings.csv); filtern nach Prioritaet oder Text, "
                            "sortieren per Klick auf die Spaltenueberschrift.")),
        '<div class="controls" id="findings-controls" hidden>'
        '<label>%s <select id="f-prio"><option value="">%s</option>%s</select></label>'
        '<label>%s <input id="f-text" type="search"></label>'
        '<span id="f-count" class="muted" role="status" data-template="%s"></span></div>'
        '<p id="f-print" class="print-note" hidden></p>' % (
            esc(t("Prioritaet")), esc(t("alle")), options, esc(t("Suche")),
            esc(t("%s von %s Fundstellen angezeigt"))),
        '<div class="table-wrap"><table id="findings-table"><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div>'
        % ("".join('<th><button type="button">%s</button></th>' % esc(c) for c in cols), "\n".join(rows)),
    ])


def build_html(ctx, report_md):
    """report.html for ctx's prioritised inventory; ``report_md`` is what ``output.build_report`` returned."""
    t = translator(ctx)
    host = ctx.inv.system.get("hostname", "")
    body, toc = markdown(report_md)
    title_html = toc[0][2] if toc and toc[0][0] == 1 else esc(t("Krypto-Inventar (CBOM) – %s", host).strip())
    if toc and toc[0][0] == 1:                       # the report's H1 moves into the page header
        body = body.split("\n", 1)[1] if "\n" in body else ""
    sec_id = "findings"
    nav = "".join('<li><a href="#%s">%s</a></li>' % (hid, h) for level, hid, h in toc if level == 2)
    nav += '<li><a href="#%s">%s</a></li>' % (sec_id, esc(t("Alle Fundstellen")))
    return "\n".join([
        "<!DOCTYPE html>",
        '<html lang="%s">' % esc(t.lang),
        "<head>",
        '<meta charset="utf-8">',
        '<meta http-equiv="Content-Security-Policy" content="%s">' % esc(CSP),
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta name="generator" content="pqc-inventory %s">' % esc(__version__),
        "<title>%s</title>" % esc(t("Krypto-Inventar (CBOM) – %s", host).strip()),
        "<style>%s</style>" % CSS,
        "</head>",
        "<body>",
        '<header><h1 id="top">%s</h1>%s</header>' % (title_html, _cards(ctx, t)),
        '<nav aria-label="%s"><strong>%s</strong><ol>%s</ol></nav>' % (esc(t("Inhalt")), esc(t("Inhalt")), nav),
        "<main>",
        body,
        _findings(ctx, t, sec_id),
        "</main>",
        "<footer>%s</footer>" % esc(t("Erstellt von pqc-inventory %s. Maschinenlesbar: cbom.cdx.json (CycloneDX 1.6), "
                                      "findings.sarif (SARIF 2.1.0), findings.csv, summary.json.", __version__)),
        "<script>%s</script>" % JS,
        "</body>",
        "</html>",
        "",
    ])
