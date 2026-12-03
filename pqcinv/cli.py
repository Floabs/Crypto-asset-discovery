"""Kommandozeile: pqc-inventory [OPTIONEN] | pqc-inventory diff ALT NEU"""
import argparse
import datetime
import json
import os
import platform
import re
import socket
import time

from . import __version__
from .core import Context
from .i18n import DEFAULT_LANG, LANGS, Translator
from .html_report import build_html
from .output import build_cbom, build_report, prioritize, summary, write_csv
from .sarif import SARIF_RESULT_LIMIT, build_sarif
from .scanners import configs, keys, runtime, secrets, software

MODULES = ["libs", "binaries", "keys", "configs", "runtime", "secrets", "sbom"]


def system_info(ctx):
    s = ctx.inv.system
    s["hostname"] = socket.gethostname()
    s["kernel"] = platform.release()
    s["machine"] = platform.machine()
    from .pkgdb import family_of, read_os_release
    osr = read_os_release()
    s["os_pretty"] = osr.get("PRETTY_NAME", platform.platform())
    s["os_id"] = osr.get("ID", "linux")
    s["os_family"] = family_of(osr)
    s["package_db"] = ctx.pkgdb.backend or "keine"
    arch = ""
    if ctx.have("dpkg"):
        arch = ctx.run(["dpkg", "--print-architecture"], record=False).strip()
    elif ctx.have("apk"):
        arch = ctx.run(["apk", "--print-arch"], record=False).strip()
    s["pkg_arch"] = arch or platform.machine()
    if not ctx.pkgdb.backend:
        ctx.note("Keine bekannte Paketdatenbank gefunden (dpkg/rpm/pacman/apk) - Paketzuordnung entfaellt")
    tools = {}
    for t, cmd in (("openssl", ["openssl", "version"]), ("OpenSSH", ["ssh", "-V"]), ("gpg", ["gpg", "--version"]),
                   ("gnutls-cli", ["gnutls-cli", "--version"]), ("gitleaks", ["gitleaks", "version"]),
                   ("syft", ["syft", "version"]), ("keytool", ["keytool", "-help"]), ("readelf", ["readelf", "--version"]),
                   ("cryptsetup", ["cryptsetup", "--version"])):
        if ctx.have(cmd[0]):
            o = ctx.run(cmd + (["-raw"] if False else []), record=False, raw=None)
            m = re.search(r"(\d+\.\d+(?:\.\d+)?[a-z]?)", o or "")
            tools[t] = m.group(1) if m else "installiert"
    s["tools"] = tools


def _requested_lang(argv):
    """--lang aus argv lesen, bevor der Parser gebaut wird, damit --help schon in dieser Sprache erscheint.

    Eigener Mini-Parser mit denselben Regeln wie argparse (Abkuerzungen wie --la, letzter Wert gilt).
    """
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--lang", default=DEFAULT_LANG)
    try:
        lang = pre.parse_known_args(argv)[0].lang
    except SystemExit:          # z. B. "--lang" ohne Wert: der eigentliche Parser meldet den Fehler
        return DEFAULT_LANG
    return lang if lang in LANGS else DEFAULT_LANG


def build_parser(t):
    ap = argparse.ArgumentParser(
        prog="pqc-inventory",
        description=t("Erstellt ein Krypto-Inventar (CycloneDX-1.6-CBOM + Markdown-Report) eines Linux-Hosts und "
                      "stuft jede Fundstelle hinsichtlich Quantensicherheit ein. Read-only."))
    ap.add_argument("-o", "--out", default=None, help=t("Ausgabeverzeichnis (Standard: ./pqc-inventory-<host>-<datum>)"))
    ap.add_argument("-m", "--modules", default=",".join(MODULES),
                    help=t("Kommagetrennt: %s (Standard: alle)", ",".join(MODULES)))
    ap.add_argument("--skip", default="", help=t("Module auslassen, z. B. --skip secrets,binaries"))
    ap.add_argument("--key-paths", default=None, help=t("Verzeichnisse fuer Schluessel/Zertifikate (kommagetrennt)"))
    ap.add_argument("--bin-paths", default=None, help=t("Verzeichnisse fuer den Binary-Scan (kommagetrennt)"))
    ap.add_argument("--secret-paths", default=None, help=t("Verzeichnisse fuer den Secret-Scan (kommagetrennt)"))
    ap.add_argument("--full", action="store_true", help=t("Schluessel/Secrets im gesamten Dateisystem (/) suchen"))
    ap.add_argument("--fast", action="store_true", help=t("Binary-Scan nur Linkage, ohne Konstanten-Suche"))
    ap.add_argument("--no-probe", action="store_true", help=t("keine TLS/SSH-Handshakes gegen lokale Dienste"))
    ap.add_argument("--max-file-mb", type=int, default=2,
                    help=t("max. Dateigroesse fuer Schluessel/Secret-Suche (MB)"))
    ap.add_argument("--secrets-tool", choices=["auto", "gitleaks", "builtin"], default="auto")
    ap.add_argument("--lang", choices=list(LANGS), default=DEFAULT_LANG,
                    help=t("Sprache von report.md, CSV-Werten und Konsole (Standard: de); CBOM und summary.json "
                           "sind sprachneutral"))
    ap.add_argument("--version", action="version", version="pqc-inventory " + __version__)
    return ap


def main(argv=None):
    import sys
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["diff"]:              # pqc-inventory diff ALT NEU: zwei Scans vergleichen (pqcinv/diff.py)
        from .diff import main as diff_main
        return diff_main(argv[1:])
    args = build_parser(Translator(_requested_lang(argv))).parse_args(argv)
    t = Translator(args.lang)

    mods = [m.strip() for m in args.modules.split(",") if m.strip()]
    mods = [m for m in mods if m not in args.skip.split(",")]
    host = socket.gethostname()
    out = args.out or "pqc-inventory-%s-%s" % (host, datetime.datetime.now().strftime("%Y%m%d-%H%M%S"))
    split = lambda s: [p for p in s.split(",") if p] if s else None
    ctx = Context(out, roots=None, max_file_mb=args.max_file_mb, probe_network=not args.no_probe, lang=args.lang)
    if not ctx.is_root:
        ctx.note("Nicht als root gestartet: /etc/shadow, fremde Home-Verzeichnisse, private Schluessel anderer "
                 "Benutzer und 'sshd -T' sind nicht vollstaendig sichtbar. Empfehlung: sudo pqc-inventory")
    t0 = time.time()
    system_info(ctx)
    ctx.log("Ausgabe nach %s" % ctx.out)
    configs.build_path_refs(ctx)          # fuer die Zuordnung Schluessel -> Programm
    steps = [("libs", lambda: software.scan_libraries(ctx)),
             ("sbom", lambda: software.scan_syft(ctx)),
             ("binaries", lambda: software.scan_binaries(ctx, split(args.bin_paths), deep=not args.fast)),
             ("configs", lambda: configs.scan_configs(ctx)),
             ("keys", lambda: keys.scan_keys(ctx, ["/"] if args.full else split(args.key_paths))),
             ("runtime", lambda: runtime.scan_runtime(ctx)),
             ("secrets", lambda: secrets.scan_secrets(ctx, ["/"] if args.full else split(args.secret_paths),
                                                       args.secrets_tool if args.secrets_tool != "builtin" else "none"))]
    for name, fn in steps:
        if name not in mods:
            continue
        try:
            fn()
        except KeyboardInterrupt:
            ctx.note("Abgebrochen in Modul %s" % name)
            break
        except Exception as ex:
            import traceback
            ctx.note("Modul %s fehlgeschlagen: %s" % (name, ex))
            ctx.save_raw("errors/%s.txt" % name, traceback.format_exc())
    ctx.log("[report] Einstufung, CBOM und Report")
    prioritize(ctx)
    cbom = build_cbom(ctx)
    cbom_name = "cbom.cdx.json"
    with open(os.path.join(ctx.out, cbom_name), "w", encoding="utf-8", errors="replace") as f:
        json.dump(cbom, f, indent=2, ensure_ascii=False, default=sorted)
    report_md = build_report(ctx, cbom_name)
    with open(os.path.join(ctx.out, "report.md"), "w", encoding="utf-8", errors="replace") as f:
        f.write(report_md)
    with open(os.path.join(ctx.out, "report.html"), "w", encoding="utf-8", errors="replace") as f:
        f.write(build_html(ctx, report_md))
    with open(os.path.join(ctx.out, "findings.sarif"), "w", encoding="utf-8", errors="replace") as f:
        sarif_log = build_sarif(ctx)
        json.dump(sarif_log, f, indent=2, ensure_ascii=False)
    write_csv(ctx, os.path.join(ctx.out, "findings.csv"))
    s = summary(ctx)
    with open(os.path.join(ctx.out, "summary.json"), "w", encoding="utf-8", errors="replace") as f:
        json.dump(dict(s, host=host, seconds=round(time.time() - t0)), f, indent=2, ensure_ascii=False)
    ctx.cleanup()
    print(t("\nFertig in %d s: %d Fundstellen, %d Verfahren, %d Bibliotheken", time.time() - t0, s["assets"],
            s["algorithms"], s["libraries"]))
    print(t("  Prioritaeten: %s", ", ".join("%s=%d" % (t.text(k), v) for k, v in s["by_priority"].items())))
    n_sarif = len(sarif_log["runs"][0]["results"])
    if n_sarif > SARIF_RESULT_LIMIT:
        print(t("  Hinweis: findings.sarif enthaelt %d Ergebnisse; GitHub Code Scanning nimmt hoechstens %d je Lauf an "
                "(z. B. mit --skip binaries oder ohne Test-/Beispielmaterial filtern).", n_sarif, SARIF_RESULT_LIMIT))
    for label, name in (("CBOM:  ", cbom_name), ("Report:", "report.md"), ("HTML:  ", "report.html"),
                        ("SARIF: ", "findings.sarif"), ("CSV:   ", "findings.csv")):
        print("  %s %s" % (label, os.path.join(ctx.out, name)))
    # Exit-Code fuer CI/Automatisierung: 2 = P1-Funde vorhanden
    return 2 if any(a.get("priority") == 1 for a in ctx.inv.assets) else 0
