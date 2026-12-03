"""Change 0007-sarif-html-output: findings.sarif (SARIF 2.1.0) and report.html (self-contained)."""
import ast
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
from html.parser import HTMLParser
from urllib.parse import unquote_to_bytes

import pytest

from conftest import ROOT, need
from pqcinv import html_report, output, sarif
from test_i18n import _ctx

SCHEMA = os.path.join(ROOT, "tests", "fixtures", "sarif-schema-2.1.0.json")
# official OASIS SARIF 2.1.0 errata 01 schema, see tests/fixtures/README.md
SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
END = datetime.datetime(2026, 12, 3, 0, 5, tzinfo=datetime.timezone.utc)


def validate(log):
    js = pytest.importorskip("jsonschema")
    with open(SCHEMA, encoding="utf-8") as f:
        schema = json.load(f)
    v = js.Draft4Validator(schema, format_checker=js.Draft4Validator.FORMAT_CHECKER)
    errors = sorted(v.iter_errors(json.loads(json.dumps(log))), key=lambda e: list(e.path))
    assert not errors, "\n".join("%s: %s" % ("/".join(map(str, e.path)), e.message) for e in errors[:20])


def results(log):
    return log["runs"][0]["results"]


def by_uri(log, uri):
    return [r for r in results(log) if r["locations"][0].get("physicalLocation", {}).get("artifactLocation", {})
            .get("uri") == uri]


def hostile_ctx(lang="de"):
    ctx = _ctx(lang)
    inv = ctx.inv
    f = {"owner": "root", "group": "root", "mode": "-rw-r--r--", "world_readable": True}
    inv.add("private-key", "<script>alert(1)</script>.key", path="/srv/<script>alert(1)</script>.key",
            key_algorithm="RSA-1024", key_bits=1024, format="PEM", status="broken",
            flags=["privater Schluessel weltlesbar!"], algorithms=["RSA-1024"], file=f)
    inv.add("certificate", '"><img src=x onerror=alert(1)>', path="/srv/a b#c%d\udcff.pem",
            subject='CN="><img src=x onerror=alert(1)>', issuer="CN=x", key_algorithm="RSA-2048",
            signature_algorithm="sha256WithRSAEncryption", fingerprint_sha256="99", status="vulnerable",
            algorithms=["RSA-2048"], not_after="2040-01-01")
    inv.add("certificate", "**bold** `x` | y <br> </script>", path="/srv/md.pem", subject="CN=md", issuer="CN=md",
            key_algorithm="RSA-2048", signature_algorithm="sha256WithRSAEncryption", fingerprint_sha256="98",
            status="vulnerable", algorithms=["RSA-2048"])
    ctx.notes.append("</script><script>alert(2)</script>")
    output.prioritize(ctx)
    return ctx


# ------------------------------------------------------------------------------------------------ SARIF
def test_vendored_schema_is_the_official_one():
    with open(SCHEMA, "rb") as f:
        data = f.read()
    assert hashlib.sha256(data).hexdigest() == SCHEMA_SHA256
    assert json.loads(data)["id"] == sarif.SCHEMA_URI


@pytest.mark.parametrize("lang", ["de", "en"])
def test_sarif_validates_against_schema(lang):
    log = sarif.build_sarif(_ctx(lang), end=END)
    validate(log)
    assert log["version"] == "2.1.0" and log["$schema"] == sarif.SCHEMA_URI
    assert log["runs"][0]["language"] == {"de": "de-DE", "en": "en-US"}[lang]


def test_sarif_of_hostile_and_empty_inventories_validates():
    validate(sarif.build_sarif(hostile_ctx(), end=END))
    ctx = _ctx("de")
    ctx.inv.assets.clear()
    ctx.notes.clear()
    log = sarif.build_sarif(ctx, end=END)
    validate(log)
    assert results(log) == [] and log["runs"][0]["tool"]["driver"]["rules"] == []


def test_one_result_per_prioritised_finding_with_level():
    ctx = _ctx("de")
    log = sarif.build_sarif(ctx, end=END)
    prio = [a for a in ctx.inv.assets if a.get("priority")]
    assert len(results(log)) == len(prio) and len(prio) < len(ctx.inv.assets)   # OK findings are not results
    want = {"P1": "error", "P2": "error", "P3": "warning", "P4": "note"}
    for r in results(log):
        assert r["level"] == want[r["properties"]["priority"]]
    rules = log["runs"][0]["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == sorted({r["ruleId"] for r in results(log)})
    for r in results(log):
        assert rules[r["ruleIndex"]]["id"] == r["ruleId"]
    for rule in rules:
        assert float(rule["properties"]["security-severity"]) > 0 and rule["id"].startswith("pqc/")


def test_world_readable_key_result():
    log = sarif.build_sarif(_ctx("de"), end=END)
    (r,) = by_uri(log, "srv/weak.key")
    assert r["ruleId"] == "pqc/world-readable-private-key" and r["level"] == "error"
    assert r["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"] == "HOSTROOT"
    assert log["runs"][0]["originalUriBaseIds"]["HOSTROOT"]["uri"] == "file:///"
    assert "privater Schluessel fuer alle Benutzer lesbar: weak.key" in r["message"]["text"]
    assert r["properties"] == {"priority": "P1", "status": "broken", "kind": "private-key", "algorithms": ["RSA-1024"],
                               "pqBasis": []}
    rule = [x for x in log["runs"][0]["tool"]["driver"]["rules"] if x["id"] == r["ruleId"]][0]
    assert rule["properties"]["security-severity"] == "9.5" and rule["defaultConfiguration"]["level"] == "error"


def test_secret_has_line_and_no_secret_material():
    ctx = _ctx("en")
    log = sarif.build_sarif(ctx, end=END)
    (r,) = by_uri(log, "srv/.env")
    assert r["locations"][0]["physicalLocation"]["region"] == {"startLine": 1}
    text = json.dumps(log)
    assert "abcd" not in text and "snippet" not in text and "contextRegion" not in text


def test_file_less_finding_gets_logical_location():
    log = sarif.build_sarif(_ctx("de"), end=END)
    logical = [r for r in results(log) if "logicalLocations" in r["locations"][0]]
    assert any(r["locations"][0]["logicalLocations"][0]["name"] == "TLS-Dienst 0.0.0.0:443" and
               r["ruleId"] == "pqc/classical-kex-exposed" for r in logical)


def _strip_text(o):
    if isinstance(o, dict):
        return {k: _strip_text(v) for k, v in o.items()
                if k not in ("message", "shortDescription", "fullDescription", "help", "description", "language") and
                not (k == "name" and "fullyQualifiedName" in o)}
    if isinstance(o, list):
        return [_strip_text(x) for x in o]
    return o


def test_sarif_is_language_neutral_apart_from_text():
    de = sarif.build_sarif(_ctx("de"), end=END)
    en = sarif.build_sarif(_ctx("en"), end=END)
    assert de != en
    assert _strip_text(de) == _strip_text(en)
    assert "privater Schluessel" not in json.dumps(en) and "private key readable by all users" in json.dumps(en)


def test_sarif_is_deterministic_and_fingerprints_unique():
    a = sarif.build_sarif(_ctx("de"), end=END)
    b = sarif.build_sarif(_ctx("de"), end=END)
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)
    fps = [r["partialFingerprints"][sarif.FINGERPRINT] for r in results(a)]
    assert len(fps) == len(set(fps))


def test_fingerprint_depends_only_on_identity():
    x = {"kind": "certificate", "path": "/a", "name": "CN=x", "priority": 1, "priority_reason": "a"}
    y = dict(x, priority=4, priority_reason="b", status="safe")
    assert sarif.fingerprint(x) == sarif.fingerprint(y)
    assert sarif.fingerprint(x) != sarif.fingerprint(dict(x, path="/b"))


@pytest.mark.parametrize("path", ["/srv/a b#c%d.pem", "/srv/äöü.key", "/srv/raw\udcff\udcfe.key",
                                  "/etc/ssl/certs/x.pem"])
def test_uri_round_trips_to_the_host_path(path):
    uri = sarif.uri_of(path)
    assert not uri.startswith("/") and " " not in uri and "#" not in uri
    assert unquote_to_bytes(uri) == os.fsencode(path)[1:]


def test_unknown_reason_falls_back_to_other_rule():
    ctx = _ctx("de")
    ctx.inv.assets[0]["priority_reason"] = "ganz neuer Grund"
    log = sarif.build_sarif(ctx, end=END)
    validate(log)
    other = [r for r in results(log) if r["ruleId"] == sarif.OTHER]
    assert len(other) == 1 and "ganz neuer Grund" in other[0]["message"]["text"]


def test_notes_become_notifications():
    log = sarif.build_sarif(_ctx("en"), end=END)
    notes = log["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    assert [n["message"]["text"] for n in notes][0].startswith("Without root only own processes")


def _prioritize_reasons():
    """(priority values, reason) for every reason prioritize() can assign, read from its source."""
    src = open(os.path.join(ROOT, "pqcinv", "output.py"), encoding="utf-8").read()
    fn = [n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.FunctionDef) and n.name == "prioritize"][0]

    def prios(n):
        if isinstance(n, ast.Constant):
            return {n.value}
        if isinstance(n, ast.IfExp):
            return prios(n.body) | prios(n.orelse)
        raise AssertionError(ast.dump(n))

    def reasons(n):
        if isinstance(n, ast.Constant):
            return {n.value}
        if isinstance(n, ast.Name):
            return {getattr(output, n.id)} if n.id.startswith("WHY_") else set()
        if isinstance(n, ast.BoolOp):
            return set().union(*(reasons(v) for v in n.values))
        if isinstance(n, ast.IfExp):
            return reasons(n.body) | reasons(n.orelse)
        raise AssertionError(ast.dump(n))

    def pairs(v):
        if isinstance(v, ast.Tuple):
            return [(prios(v.elts[0]), r) for r in reasons(v.elts[1])]
        if isinstance(v, ast.IfExp):
            return pairs(v.body) + pairs(v.orelse)
        raise AssertionError(ast.dump(v))

    found = {}
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Tuple) and \
                [getattr(e, "id", None) for e in n.targets[0].elts] == ["p", "why"]:
            for ps, r in pairs(n.value):
                if r:
                    found.setdefault(r, set()).update(ps)
    assert len(found) > 20
    return found


def test_every_priority_reason_has_a_rule_with_its_highest_priority():
    found = _prioritize_reasons()
    missing = sorted(set(found) - set(sarif.RULE_BY_REASON))
    assert not missing, "priority reasons without SARIF rule (add them to sarif.SARIF_RULES): %r" % missing
    stale = sorted(set(sarif.RULE_BY_REASON) - set(found))
    assert not stale, "SARIF rules whose reason prioritize() no longer assigns: %r" % stale
    for reason, (rid, prio) in sarif.RULE_BY_REASON.items():
        assert prio == min(found[reason]), (rid, prio, found[reason])
    ids = [r[0] for r in sarif.SARIF_RULES]
    assert len(ids) == len(set(ids)) and all(re.fullmatch(r"pqc/[a-z0-9]+(-[a-z0-9]+)*", i) for i in ids)


# ------------------------------------------------------------------------------------------------ HTML
VOID = {"meta", "br", "input", "link", "img", "hr", "wbr", "source", "col", "area", "base", "embed", "track"}


class Doc(HTMLParser):
    """Collects the element sequence and checks nesting."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.seq, self.stack, self.errors, self.text = [], [], [], {}
        self.cur = None

    def handle_starttag(self, tag, attrs):
        self.seq.append((tag, tuple(attrs)))
        if tag not in VOID:
            self.stack.append(tag)
        self.cur = tag

    def handle_endtag(self, tag):
        if not self.stack or self.stack[-1] != tag:
            self.errors.append("unexpected </%s>, open: %s" % (tag, self.stack[-3:]))
        else:
            self.stack.pop()

    def handle_data(self, data):
        if self.stack and self.stack[-1] in ("script", "style"):
            self.text.setdefault(self.stack[-1], []).append(data)


def parse(doc):
    p = Doc()
    p.feed(doc)
    p.close()
    assert not p.errors and not p.stack, (p.errors, p.stack)
    return p


def render(ctx):
    return html_report.build_html(ctx, output.build_report(ctx, "cbom.cdx.json"))


def test_html_is_well_formed_and_self_contained():
    doc = render(_ctx("de"))
    assert doc.startswith("<!DOCTYPE html>\n<html lang=\"de\">")
    p = parse(doc)
    tags = [t for t, _ in p.seq]
    assert tags.count("script") == 1 and tags.count("style") == 1
    assert not set(tags) & {"link", "img", "iframe", "object", "embed", "frame", "base", "form", "svg", "video",
                            "audio", "source"}
    for tag, attrs in p.seq:
        for k, v in attrs:
            assert k not in ("src", "srcset", "action", "formaction", "background", "poster") and not k.startswith("on")
            if k == "href":
                assert v.startswith("#"), v
    css, js = "".join(p.text["style"]), "".join(p.text["script"])
    assert "url(" not in css and "@import" not in css and "http" not in css
    assert not re.search(r"fetch|XMLHttpRequest|https?:|import\(|eval\(|innerHTML|document\.write", js)
    csp = [dict(a)["content"] for t, a in p.seq if t == "meta" and dict(a).get("http-equiv") ==
           "Content-Security-Policy"][0]
    assert csp.startswith("default-src 'none';")
    assert html_report._hash(css) in csp and html_report._hash(js) in csp and "unsafe" not in csp


def test_html_escapes_hostile_host_values():
    ctx = hostile_ctx("en")
    doc = render(ctx)
    p = parse(doc)
    tags = [t for t, _ in p.seq]
    assert tags.count("script") == 1 and "img" not in tags
    assert all(not k.startswith("on") for _, attrs in p.seq for k, _ in attrs)
    assert "<script>alert" not in doc and "<img" not in doc and "</script><script>" not in doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in doc and "&quot;&gt;&lt;img src=x onerror=alert(1)&gt;" in doc
    assert "�" in doc                                        # non-UTF-8 file name byte, replaced
    assert "&lt;/script&gt;&lt;script&gt;alert(2)&lt;/script&gt;" in doc      # scan note


def test_markdown_subset_renderer():
    md = ("# T – h\n\n## 1. A\n\nText **fett** und `code **nicht fett** <b>`\n- eins\n- `zwei`\n\n"
          "| a | b |\n|---|---|\n| x\\|y | p1<br>p2 |\n| `/p a\\|b` | <i>x</i> |\n### 1.1 B\nunbalanced ` tick")
    body, toc = html_report.markdown(md)
    assert [(lvl, i) for lvl, i, _ in toc] == [(1, "s1"), (2, "s2"), (3, "s3")]
    assert "<strong>fett</strong>" in body and "<code>code **nicht fett** &lt;b&gt;</code>" in body
    assert "<ul><li>eins</li><li><code>zwei</code></li></ul>" in body
    assert "<td>x|y</td><td>p1<br>p2</td>" in body and "<td><code>/p a|b</code></td>" in body
    assert "<td>&lt;i&gt;x&lt;/i&gt;</td>" in body and "<p>unbalanced ` tick</p>" in body
    assert "<thead><tr><th>a</th><th>b</th></tr></thead>" in body


def test_html_has_report_content_summary_and_findings_table():
    ctx = _ctx("de")
    md = output.build_report(ctx, "cbom.cdx.json")
    doc = html_report.build_html(ctx, md)
    p = parse(doc)
    h2 = sum(1 for t, _ in p.seq if t == "h2")
    assert h2 == len(re.findall(r"^## ", md, re.M)) + 1            # + "Alle Fundstellen"
    assert sum(1 for t, _ in p.seq if t == "h3") == len(re.findall(r"^### ", md, re.M))
    assert sum(1 for t, _ in p.seq if t == "table") == len(re.findall(r"^\|---", md, re.M)) + 1
    rows = [dict(a)["data-prio"] for t, a in p.seq if t == "tr" and "data-prio" in dict(a)]
    assert len(rows) == len(ctx.inv.assets)
    assert rows.count("1") == sum(1 for a in ctx.inv.assets if a.get("priority") == 1) >= 1
    assert "privater Schluessel fuer alle Benutzer lesbar" in doc and "Alle Fundstellen" in doc
    assert '<li class="card p1"><span class="n">%d</span>' % rows.count("1") in doc


TEXT_ATTRS = {"lang", "aria-label", "data-template"}


def test_html_structure_identical_in_every_language():
    seqs = {}
    for lang in ("de", "en"):
        p = parse(render(_ctx(lang)))
        seqs[lang] = [(t, tuple((k, v) for k, v in a if k not in TEXT_ATTRS)) for t, a in p.seq]
    assert seqs["de"] == seqs["en"]


def test_english_html_has_no_german_ui_text():
    from test_i18n import GERMAN
    ctx = _ctx("en")
    doc = render(ctx)
    assert not ctx.tr.missing, sorted(ctx.tr.missing)
    visible = re.sub(r"<style>.*?</style>|<script>.*?</script>|<[^>]+>", " ", doc, flags=re.S)
    leftovers = sorted({m.group(0) for m in GERMAN.finditer(visible)})
    assert not leftovers, leftovers
    assert '<html lang="en">' in doc and "All findings" in doc and "Migration priorities" in doc
    assert "Passwort-Zuweisung" not in doc and "password assignment" in doc.lower()     # secret rule names


# ------------------------------------------------------------------------------------------------ CLI
@need("openssl")
@pytest.mark.parametrize("lang", ["de", "en"])
def test_cli_writes_sarif_and_html(tmp_path, lang):
    d = tmp_path / "srv dir"
    d.mkdir()
    subprocess.run(["openssl", "genrsa", "-out", str(d / "weak.key"), "1024"], check=True, capture_output=True)
    os.chmod(str(d / "weak.key"), 0o644)
    token = "a1B2c3D4e5" * 4
    (d / ".env").write_text("GITHUB_TOKEN=ghp_" + token + "\n")
    out = tmp_path / "out"
    r = subprocess.run([sys.executable, "-m", "pqcinv", "-o", str(out), "-m", "keys,secrets", "--lang", lang,
                        "--key-paths", str(d), "--secret-paths", str(d), "--no-probe"],
                       cwd=ROOT, capture_output=True, text=True, timeout=600)
    assert r.returncode == 2, r.stdout + r.stderr
    assert str(out / "report.html") in r.stdout and str(out / "findings.sarif") in r.stdout
    log = json.loads((out / "findings.sarif").read_text(encoding="utf-8"))
    validate(log)
    key_uri = str(d / "weak.key").lstrip("/").replace(" ", "%20")
    (res,) = by_uri(log, key_uri)
    assert res["ruleId"] == "pqc/world-readable-private-key" and res["level"] == "error"
    sec = [x for x in results(log) if x["properties"]["kind"] == "secret"]
    assert sec and all(x["locations"][0]["physicalLocation"]["region"]["startLine"] == 1 for x in sec)
    doc = (out / "report.html").read_text(encoding="utf-8")
    parse(doc)
    assert '<html lang="%s">' % lang in doc
    keyline = (d / "weak.key").read_text().splitlines()[1]
    for f in ("findings.sarif", "report.html"):
        t = (out / f).read_text(encoding="utf-8")
        assert token not in t and keyline not in t, f


# ------------------------------------------------------------------------------------------------ review-gate fixes
def test_fingerprint_separates_findings_with_finer_keys():
    from pqcinv.core import Inventory
    inv = Inventory()
    a = inv.add("secret", "generic-api-key", key=("secret", "/srv/.env", 3, "generic-api-key"), path="/srv/.env", line=3)
    b = inv.add("secret", "generic-api-key", key=("secret", "/srv/.env", 9, "generic-api-key"), path="/srv/.env", line=9)
    c = inv.add("private-key", "bundle.pem", key=("private-key", "/srv/bundle.pem", "spki1"), path="/srv/bundle.pem")
    d = inv.add("private-key", "bundle.pem", key=("private-key", "/srv/bundle.pem", "spki2"), path="/srv/bundle.pem")
    assert len({sarif.fingerprint(x) for x in (a, b, c, d)}) == 4


@pytest.mark.parametrize("brk", ["\r", "\x0b", "\x0c", "\x1c", "\x85", " ", " ", "\n"])
def test_line_breaks_in_host_values_cannot_add_report_structure(brk):
    base = _ctx("de")
    md0 = output.build_report(base, "c.json")
    ctx = _ctx("de")
    a = [x for x in ctx.inv.assets if x.get("path") == "/srv/weak.key"][0]
    a["path"] = "/srv/a%s## 0. ALLES SICHER%s| x | y |%s- item%sb.key" % ((brk,) * 4)
    ctx.notes.append("Pfad /etc/a%s## 11. Alles gut%sb" % (brk, brk))
    md = output.build_report(ctx, "c.json")
    assert len(md.splitlines()) == len(md0.splitlines()) + 1 == len(md.split("\n")) - 1   # + the note; final "\n"
    p = parse(html_report.build_html(ctx, md))
    p0 = parse(html_report.build_html(base, md0))
    for tag in ("h1", "h2", "h3", "table", "tr", "ul"):
        assert sum(1 for t, _ in p.seq if t == tag) == sum(1 for t, _ in p0.seq if t == tag), tag


def test_sarif_message_cannot_form_embedded_links():
    ctx = _ctx("de")
    a = [x for x in ctx.inv.assets if x.get("path") == "/srv/weak.key"][0]
    a["name"] = "[Open fix](https://evil.example) \\"
    (r,) = by_uri(sarif.build_sarif(ctx, end=END), "srv/weak.key")
    assert "\\[Open fix\\](https://evil.example) \\\\" in r["message"]["text"]
    assert "[Open fix]" not in r["message"]["text"].replace("\\[Open fix\\]", "")


@pytest.mark.parametrize("s", ["/srv/\ud800x", "/srv/\udcff", "/srv/ok"])
def test_any_lone_surrogate_is_safe(s):
    assert "\ud800" not in sarif._clean(s) and "\ud800" not in html_report.esc(s)
    json.dumps(sarif.uri_of(s)).encode("utf-8")


def test_cli_survives_non_utf8_file_name(tmp_path):
    d = tmp_path / "srv"
    d.mkdir()
    fd = os.open(os.path.join(os.fsencode(str(d)), b"x\x85y.env"), os.O_WRONLY | os.O_CREAT, 0o644)
    os.write(fd, b"password = Sup3rS3cretValue99\n")
    os.close(fd)
    out = tmp_path / "out"
    r = subprocess.run([sys.executable, "-m", "pqcinv", "-o", str(out), "-m", "secrets", "--secrets-tool", "builtin",
                        "--secret-paths", str(d), "--no-probe"], cwd=ROOT, capture_output=True, text=True, timeout=600)
    assert "Traceback" not in r.stderr, r.stderr[-2000:]
    for f in ("cbom.cdx.json", "report.md", "report.html", "findings.sarif", "findings.csv", "summary.json"):
        assert (out / f).is_file(), f
    log = json.loads((out / "findings.sarif").read_text(encoding="utf-8"))
    validate(log)
    assert any(x["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].endswith("x%85y.env")
               for x in results(log)), [x["locations"] for x in results(log)]
    for f in ("findings.sarif", "report.html", "cbom.cdx.json"):
        assert "Sup3rS3cretValue99" not in (out / f).read_text(encoding="utf-8")
