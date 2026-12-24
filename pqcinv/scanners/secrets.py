"""Secrets (API-Token, Passwoerter, Zugangsdaten) - immer redigiert ausgegeben.

Bevorzugt gitleaks (falls installiert), sonst eingebaute Regeln. Ergebnisse enthalten NIE den
Klartext des Secrets, nur Regel, Datei, Zeile, Rechte und einen gekuerzten Hinweis.
"""
import json
import os
import re

from ..core import failure_reason, file_meta
from .software import DOWNLOAD_CACHE, iter_files, SKIP_DIRS

DEFAULT_SECRET_DIRS = ["/etc", "/home", "/root", "/opt", "/srv", "/var/www", "/usr/local/etc", "/var/lib/jenkins"]

RULES = [
    ("AWS Access Key", r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
    ("GitHub Token", r"\b(gh[pousr]_[0-9A-Za-z]{36,})\b"),
    ("GitLab Token", r"\b(glpat-[0-9A-Za-z_-]{20,})\b"),
    ("Slack Token", r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b"),
    ("Google API Key", r"\b(AIza[0-9A-Za-z_-]{35})\b"),
    ("Stripe Secret Key", r"\b(sk_live_[0-9A-Za-z]{20,})\b"),
    ("OpenAI/Anthropic API Key", r"\b(sk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,})\b"),
    ("JSON Web Token", r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
    ("Zugangsdaten in URL", r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:([^\s/@]{4,})@[^\s/]+"),
    ("Passwort-Zuweisung", r"(?i)(?:^|[\s\"'{,]|[A-Za-z0-9]+_)(?:password|passwd|pwd|secret|api[_-]?key|token|client_secret)"
                           r"[\"']?\s*[:=]\s*[\"']?([^\s\"'#,;]{6,})"),
    ("WireGuard PrivateKey", r"(?im)^\s*PrivateKey\s*=\s*([A-Za-z0-9+/]{42,44}=)"),
]
RULES_C = [(n, re.compile(r)) for n, r in RULES]
PLACEHOLDER = re.compile(r"(?i)^(\$\{?|%\(|<|\{\{|changeme|password|secret|example|xxx+|\*+|none|null|true|false|"
                         r"your[_-]|dummy|test)")
GENERIC_RULES = ("Passwort-Zuweisung", "Zugangsdaten in URL")
CONFIG_LIKE = re.compile(r"(\.env(\.\w+)?|\.ini|\.cfg|\.conf|\.cnf|\.properties|\.ya?ml|\.toml|\.json|\.netrc|"
                         r"\.pgpass|\.git-credentials|credentials|\.htpasswd|\.npmrc|\.pypirc|/etc/[^.]+)$", re.I)
CODE_OR_TEST = re.compile(r"/(tests?|testdata|examples?|samples?|docs?|fixtures|vendor(?:ed)?|third_party|"
                          r"site-packages|dist-packages|gems|node_modules|lib/ruby|share/doc)/", re.I)
TEXT_EXT_SKIP = (".so", ".a", ".o", ".pyc", ".png", ".jpg", ".gif", ".gz", ".xz", ".zst", ".zip", ".deb", ".mo",
                 ".woff", ".woff2", ".ttf", ".pdf", ".iso", ".img", ".jar", ".svg", ".ico", ".sqlite", ".db")


def redact(s):
    return (s[:4] + "..." + "(%d Zeichen)" % len(s)) if len(s) > 8 else "***"


BUILD_CACHE = re.compile(r"^(.*?/(?:node_modules|site-packages|\.cache|\.git/objects|__pycache__))/", re.S)
# rules that guess from a name next to a random-looking value, instead of recognising a token format
GUESSING_RULES = ("Passwort-Zuweisung", "generic-api-key")
SBOM_MARK = re.compile(rb'"bomFormat"\s*:\s*"CycloneDX"|"spdxVersion"\s*:\s*"SPDX-|^SPDXVersion:\s*SPDX-', re.M)
# files in which "key = random value" usually is a key, beyond CONFIG_LIKE (which limits the built-in generic rules)
SETTINGS_LIKE = re.compile(r"(^/etc/.*|\.tfvars|\.envrc|\.sh|\.service|/\.(?:bash|zsh)(?:rc|env|_profile)|/\.profile|"
                           r"/\.(?:git|ssh|kube)/config|"
                           r"/[\w.-]*(?:config|settings|secrets?|credentials?)[\w.-]*\.(?:php|py|rb|js|ts))$", re.I)


def cache_dir(path):
    """Package or build cache that holds the file (downloaded third-party code), None if it lies in none."""
    m = DOWNLOAD_CACHE.match(path) or BUILD_CACHE.match(path)
    return m.group(1) if m else None


class SecretFindings:
    """Collects matches as one finding per file and rule: a key list of 400 lines is one place to look at, not 400
    findings (0018). The finding keeps the number of matches and their lines."""

    def __init__(self, ctx):
        self.ctx = ctx
        self.hits = {}           # (path, rule id) -> {"lines": {line: hint}, "rule", "tool"}
        self.lines = {}          # (path, line) -> rule ids
        self.caches = {}         # cache directory -> files or matches left out
        self.sbom = {}           # path -> bool

    def skipped(self, path):
        """Binary/archive files and package caches: never reported, by the built-in rules or gitleaks."""
        if path.endswith(TEXT_EXT_SKIP):
            return True
        c = cache_dir(path)
        if c:
            self.caches[c] = self.caches.get(c, 0) + 1
        return c is not None

    def _is_sbom(self, path):
        """SBOM/CBOM documents are full of identifiers and fingerprints next to words like "key"."""
        if path not in self.sbom:
            head = b""
            if path.lower().endswith((".json", ".cdx", ".spdx")):
                try:
                    with self.ctx.fs.open(path, "rb") as f:
                        head = f.read(65536)
                        f.seek(max(65536, os.fstat(f.fileno()).st_size - 65536))   # keys can be in any order
                        head += b"\n" + f.read()
                except OSError:
                    pass
            self.sbom[path] = bool(SBOM_MARK.search(head))
        return self.sbom[path]

    def add(self, rule_id, path, line, *, rule, hint, tool):
        """Record a match; returns 1 if it is new, 0 for a repeated (path, line, rule)."""
        h = self.hits.setdefault((path, rule_id), {"lines": {}, "rule": rule, "tool": tool})
        if line in h["lines"]:
            return 0
        h["lines"][line] = hint
        self.lines.setdefault((path, line), []).append(rule_id)
        return 1

    def only_guessed(self, path, line):
        return all(r in GUESSING_RULES for r in self.lines.get((path, line), ()))

    def drop_line(self, path, line):
        """Remove the matches of a line, returns their number."""
        rules = self.lines.pop((path, line), [])
        for r in rules:
            h = self.hits[(path, r)]
            del h["lines"][line]
            if not h["lines"]:
                del self.hits[(path, r)]
        return len(rules)

    def finish(self):
        """Write the findings into the inventory, once per scan."""
        for (path, rid), h in self.hits.items():
            confidence = ""
            if rid in GUESSING_RULES:
                if self._is_sbom(path):
                    confidence = "sbom"
                elif not (SETTINGS_LIKE.search(path) or CONFIG_LIKE.search(path)):
                    confidence = "guess"
            lines = sorted(h["lines"], key=lambda n: n or 0)
            self.ctx.inv.add(
                "secret", rid, key=("secret", path, rid), path=path, line=lines[0], lines=lines, count=len(lines),
                rule=h["rule"], hint=h["lines"][lines[0]], tool=h["tool"], confidence=confidence,
                test_material=bool(CODE_OR_TEST.search(path)), file=file_meta(path, self.ctx.fs),
                package=self.ctx.pkg_of(path), status="unknown")
        if self.caches:
            dirs = sorted(self.caches)
            self.ctx.note("Secret-Suche: Paket- und Build-Caches mit fremdem Code ausgelassen (%d): %s" % (
                len(dirs), ", ".join(dirs[:10] + ["..."] * (len(dirs) > 10))))


def scan_gitleaks(ctx, roots, out):
    found = 0
    fs = ctx.fs
    for root in roots:
        if not fs.isdir(root):
            continue
        # image mode: the confined directory (gitleaks does not follow symlinks), guest paths in findings
        hroot = fs.resolve(root)
        if not hroot:
            continue
        rep = os.path.join(ctx.tmp, "gitleaks.json")
        res = {}
        ctx.run(["gitleaks", "dir", hroot, "--redact", "--no-banner", "--exit-code", "0", "--report-format", "json",
                 "--report-path", rep, "--max-target-megabytes", str(max(1, ctx.max_file // 1048576))], timeout=1800, result=res,
                progress="gitleaks")
        if not os.path.exists(rep):
            ctx.run(["gitleaks", "detect", "--no-git", "--source", hroot, "--redact", "--no-banner", "--exit-code", "0",
                     "--report-format", "json", "--report-path", rep], timeout=1800, result=res,
                progress="gitleaks")
        try:
            data = json.load(open(rep))
        except (OSError, ValueError):
            ctx.note("gitleaks lieferte kein Ergebnis fuer %s (%s)" % (root, failure_reason(res)))
            if os.path.exists(rep):
                os.unlink(rep)      # never read as the result of the next directory
            continue
        os.unlink(rep)
        if res.get("rc"):       # --exit-code 0: not zero means errors, not findings
            ctx.note("gitleaks meldete einen Fehler, Ergebnis fuer %s moeglicherweise unvollstaendig (%s)" % (
                root, failure_reason(res)))
        for d in data or []:
            path = d.get("File", "")
            if not fs.live:
                rel = os.path.relpath(path if os.path.isabs(path) else os.path.join(hroot, path), hroot)
                if rel == ".." or rel.startswith("../"):
                    continue
                path = (root.rstrip("/") or "") + "/" + rel
            elif not os.path.isabs(path):
                path = os.path.join(hroot, path)
            if fs.in_scan_output(path):     # gitleaks walks by itself: this and earlier pqc-inventory outputs (0017)
                continue
            if out.skipped(path):         # same files the built-in rules leave out (0017)
                continue
            rid = d.get("RuleID") or "secret"
            found += out.add(rid, path, d.get("StartLine"), rule=d.get("Description") or rid,
                             hint="REDACTED (gitleaks)", tool="gitleaks")
    return found


def scan_builtin(ctx, roots, out):
    """Built-in rules; lines already in ``out`` (reported by gitleaks) are left out, unless gitleaks only guessed and a
    built-in rule recognises the token format."""
    skip_lines = frozenset(out.lines)
    found = 0
    ctx.cmdlog.write("$ python: eingebaute Secret-Regeln (%s) ueber %s\n" % (", ".join(n for n, _ in RULES), " ".join(roots)))
    fs = ctx.fs
    for path, st in iter_files(roots, skip=SKIP_DIRS + ("/etc/ssl/certs", "/usr/share"), fs=fs):
        if st.st_size == 0 or st.st_size > min(ctx.max_file, 1024 * 1024) or out.skipped(path):
            continue
        try:
            with fs.open(path, "rb") as f:
                data = f.read()
        except OSError:
            continue
        if b"\0" in data[:2048]:
            continue
        txt = data.decode(errors="replace")
        generic_ok = bool(CONFIG_LIKE.search(path)) and not CODE_OR_TEST.search(path) and "/etc/ssl/" not in path
        for lineno, line in enumerate(txt.splitlines(), 1):
            if len(line) > 2000:
                continue
            for name, rx in RULES_C:
                if name in GENERIC_RULES and not generic_ok:
                    continue
                m = rx.search(line)
                if not m or (path, lineno) in skip_lines and (name in GENERIC_RULES or not out.only_guessed(path, lineno)):
                    continue
                val = m.group(1)
                if name == "Passwort-Zuweisung" and (PLACEHOLDER.match(val) or val.startswith(("/", "$"))):
                    continue
                if (path, lineno) in skip_lines:        # a recognised format says more than gitleaks' guess
                    found -= out.drop_line(path, lineno)
                found += out.add(name, path, lineno, rule=name, hint=redact(val), tool="pqc-inventory")
                break
    return found


def scan_secrets(ctx, roots=None, tool="auto"):
    ctx.log("[secrets] Secrets (redigiert)")
    roots = [r for r in (roots or DEFAULT_SECRET_DIRS) if ctx.fs.isdir(r)]
    out = SecretFindings(ctx)
    if tool in ("auto", "gitleaks") and ctx.have("gitleaks"):
        n = scan_gitleaks(ctx, roots, out)
        ctx.inv.system["secret_tool"] = "gitleaks"
        if tool == "auto":
            # gitleaks has no generic config-password rules and skips some key ids: built-in rules add
            # what it missed, never a second finding for a line gitleaks already reported
            n += scan_builtin(ctx, roots, out)
            ctx.inv.system["secret_tool"] = "gitleaks + eingebaute Regeln"
    else:
        if tool == "gitleaks":
            ctx.note("gitleaks nicht installiert - eingebaute Regeln verwendet")
        n = scan_builtin(ctx, roots, out)
        ctx.inv.system["secret_tool"] = "eingebaute Regeln"
    out.finish()
    ctx.log("   %d moegliche Secrets in %d Dateien" % (n, len({p for p, _ in out.hits})))
