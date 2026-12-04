"""Secrets (API-Token, Passwoerter, Zugangsdaten) - immer redigiert ausgegeben.

Bevorzugt gitleaks (falls installiert), sonst eingebaute Regeln. Ergebnisse enthalten NIE den
Klartext des Secrets, nur Regel, Datei, Zeile, Rechte und einen gekuerzten Hinweis.
"""
import json
import os
import re

from ..core import file_meta
from .software import iter_files, SKIP_DIRS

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


def _skipped_file(path):
    """Binary/archive files and package caches: never reported as secrets, by the built-in rules or gitleaks."""
    return path.endswith(TEXT_EXT_SKIP) or any(d in path for d in ("/node_modules/", "/site-packages/", "/.cache/",
                                                                     "/.git/objects/", "/__pycache__/"))


def scan_gitleaks(ctx, roots):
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
        ctx.run(["gitleaks", "dir", hroot, "--redact", "--no-banner", "--exit-code", "0", "--report-format", "json",
                 "--report-path", rep, "--max-target-megabytes", str(max(1, ctx.max_file // 1048576))], timeout=1800)
        if not os.path.exists(rep):
            ctx.run(["gitleaks", "detect", "--no-git", "--source", hroot, "--redact", "--no-banner", "--exit-code", "0",
                     "--report-format", "json", "--report-path", rep], timeout=1800)
        try:
            data = json.load(open(rep))
        except (OSError, ValueError):
            continue
        os.unlink(rep)
        for d in data:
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
            if _skipped_file(path):         # same files the built-in rules leave out (0017)
                continue
            ctx.inv.add("secret", d.get("RuleID", "secret"), key=("secret", path, d.get("StartLine"), d.get("RuleID")),
                        path=path, line=d.get("StartLine"), rule=d.get("Description") or d.get("RuleID"),
                        test_material=bool(CODE_OR_TEST.search(path)),
                        hint="REDACTED (gitleaks)", tool="gitleaks", file=file_meta(path, fs),
                        package=ctx.pkg_of(path), status="unknown")
            found += 1
    return found


def scan_builtin(ctx, roots, skip_lines=frozenset()):
    """Built-in rules; skip_lines = {(path, line)} already reported by gitleaks."""
    found = 0
    ctx.cmdlog.write("$ python: eingebaute Secret-Regeln (%s) ueber %s\n" % (", ".join(n for n, _ in RULES), " ".join(roots)))
    fs = ctx.fs
    for path, st in iter_files(roots, skip=SKIP_DIRS + ("/etc/ssl/certs", "/usr/share"), fs=fs):
        if st.st_size == 0 or st.st_size > min(ctx.max_file, 1024 * 1024) or _skipped_file(path):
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
                if not m or (path, lineno) in skip_lines:
                    continue
                val = m.group(1)
                if name == "Passwort-Zuweisung" and (PLACEHOLDER.match(val) or val.startswith(("/", "$"))):
                    continue
                ctx.inv.add("secret", name, key=("secret", path, lineno, name), path=path, line=lineno, rule=name,
                            test_material=bool(CODE_OR_TEST.search(path)),
                            hint=redact(val), tool="pqc-inventory", file=file_meta(path, fs),
                            package=ctx.pkg_of(path), status="unknown")
                found += 1
                break
    return found


def scan_secrets(ctx, roots=None, tool="auto"):
    ctx.log("[secrets] Secrets (redigiert)")
    roots = [r for r in (roots or DEFAULT_SECRET_DIRS) if ctx.fs.isdir(r)]
    if tool in ("auto", "gitleaks") and ctx.have("gitleaks"):
        n = scan_gitleaks(ctx, roots)
        ctx.inv.system["secret_tool"] = "gitleaks"
        if tool == "auto":
            # gitleaks has no generic config-password rules and skips some key ids: built-in rules add
            # what it missed, never a second finding for a line gitleaks already reported
            seen = {(a.get("path"), a.get("line")) for a in ctx.inv.assets if a["kind"] == "secret"}
            n += scan_builtin(ctx, roots, skip_lines=seen)
            ctx.inv.system["secret_tool"] = "gitleaks + eingebaute Regeln"
    else:
        if tool == "gitleaks":
            ctx.note("gitleaks nicht installiert - eingebaute Regeln verwendet")
        n = scan_builtin(ctx, roots)
        ctx.inv.system["secret_tool"] = "eingebaute Regeln"
    ctx.log("   %d moegliche Secrets" % n)
