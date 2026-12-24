"""Kommandozeile: pqc-inventory [OPTIONEN] | diff ALT NEU | merge SCAN... | ssh HOST... [-- OPTIONEN]"""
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
from .i18n import AUTO, DEFAULT_LANG, LANG_CHOICES, LANGS, Translator, resolve_lang
from .html_report import build_html
from .output import build_cbom, build_report, prioritize, summary, write_csv
from .sarif import SARIF_RESULT_LIMIT, build_sarif
from .scanners import configs, keys, runtime, secrets, software

EXIT_IMAGE = 3          # --image input not scannable (corrupt, tampered, ambiguous, too large): no inventory written
MODULES = ["libs", "binaries", "keys", "configs", "runtime", "secrets", "sbom"]


ELF_MACHINE = {3: "i686", 8: "mips", 20: "ppc", 21: "ppc64", 22: "s390x", 40: "arm", 62: "x86_64",
               183: "aarch64", 243: "riscv64", 258: "loongarch64"}
DPKG_ARCH = {"x86_64": "amd64", "aarch64": "arm64", "i686": "i386", "arm": "armhf", "ppc64le": "ppc64el",
             "riscv64": "riscv64", "s390x": "s390x", "mips": "mips", "loongarch64": "loong64"}


def image_machine(fs):
    """Architecture of an image from the ELF header of a core binary (nothing is executed)."""
    for p in ("/bin/sh", "/usr/bin/env", "/bin/busybox", "/usr/bin/bash"):
        try:
            with fs.open(p, "rb") as f:
                h = f.read(20)
        except (OSError, ValueError):
            continue
        if len(h) == 20 and h[:4] == b"\x7fELF":
            m = int.from_bytes(h[18:20], "little" if h[5] == 1 else "big")
            if m == 21 and h[5] == 1:
                return "ppc64le"
            if m in ELF_MACHINE:
                return ELF_MACHINE[m]
    return ""


def system_info(ctx):
    s = ctx.inv.system
    fs = ctx.fs
    if ctx.live:
        s["hostname"] = socket.gethostname()
        s["kernel"] = platform.release()
        s["machine"] = platform.machine()
    else:
        # an image has no running kernel; hostname and architecture come from its files (0008)
        hn = (fs.read_text("/etc/hostname", limit=4096) or "").strip().splitlines()
        img = ctx.image or {}
        label = img.get("ref") or img.get("source") if img else os.path.basename(fs.root.rstrip("/"))
        s["hostname"] = hn[0].strip() if hn and hn[0].strip() else label
        s["kernel"] = "-"
        s["machine"] = image_machine(fs) or img.get("architecture") or "-"
        s["scan_target"] = "image" if img else "rootfs"
    from .pkgdb import family_of, read_os_release
    osr = read_os_release(fs)
    # an image never gets the scanning host's platform string (scratch/distroless images have no os-release)
    s["os_pretty"] = osr.get("PRETTY_NAME") or (platform.platform() if ctx.live else
                                                 " ".join(x for x in (osr.get("NAME") or osr.get("ID", ""),
                                                                      osr.get("VERSION_ID", "")) if x) or "unbekannt")
    s["os_id"] = osr.get("ID", "linux")
    s["os_family"] = family_of(osr)
    s["package_db"] = ctx.pkgdb.backend or "keine"
    arch = ""
    if not ctx.live:
        arch = (fs.read_text("/etc/apk/arch", limit=256) or "").strip() if ctx.pkgdb.backend == "apk" else ""
        if not arch and ctx.pkgdb.backend == "dpkg":
            arch = DPKG_ARCH.get(s["machine"], "")
        arch = arch or (s["machine"] if s["machine"] != "-" else "")
        if ctx.pkgdb.backend == "rpm" and not ctx.have("rpm"):
            ctx.note("Image mit rpm-Datenbank, aber rpm ist auf dem scannenden Host nicht installiert - "
                     "Paketzuordnung entfaellt")
    elif ctx.have("dpkg"):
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
    # the "without installation" path (python3 -m pqcinv) runs with whatever is installed: say what is missing
    # instead of silently reporting less (0017); syft/gitleaks/keytool have their own notes or are optional
    need = ["openssl", "ssh-keygen", "gpg", "readelf"] + (["ssh", "ss", "gnutls-cli"] if ctx.live else [])
    missing = [x for x in need if not ctx.have(x)]
    if missing:
        ctx.note("Werkzeuge nicht installiert, weniger Ergebnisse: %s - install.sh installiert sie" % ", ".join(missing))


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
    lang = resolve_lang(lang)
    return lang if lang in LANGS else DEFAULT_LANG


def build_parser(t):
    ap = argparse.ArgumentParser(
        prog="pqc-inventory",
        description=t("Erstellt ein Krypto-Inventar (CycloneDX-1.6-CBOM + Markdown-Report) eines Linux-Hosts und "
                      "stuft jede Fundstelle hinsichtlich Quantensicherheit ein. Read-only."))
    ap.add_argument("-o", "--out", default=None, help=t("Ausgabeverzeichnis (Standard: ./pqc-inventory-<host>-<datum>)"))
    ap.add_argument("--root", default="/", metavar="DIR",
                    help=t("entpacktes Container-Image / Root-Dateisystem offline scannen (z. B. docker export | "
                           "tar -x), ohne es auszufuehren; Pfade werden innerhalb von DIR aufgeloest "
                           "(Standard: / = dieser Host)"))
    ap.add_argument("--image", default=None, metavar="PATH",
                    help=t("Image-Archiv oder OCI-Layout offline scannen (docker save, podman save, skopeo copy "
                           "oci:/oci-archive:); Layer werden in ein privates Temp-Verzeichnis entpackt, nichts wird "
                           "ausgefuehrt"))
    ap.add_argument("--image-ref", default=None, metavar="REF",
                    help=t("Image im Archiv waehlen, wenn es mehrere enthaelt (Tag oder Digest)"))
    ap.add_argument("--platform", default=None, metavar="OS/ARCH",
                    help=t("Plattform eines Multi-Plattform-Images waehlen, z. B. linux/arm64"))
    ap.add_argument("--image-max-gb", type=int, default=16, metavar="N",
                    help=t("max. entpackte Groesse des Images in GB (Standard: 16)"))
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
    ap.add_argument("--syft-timeout", type=int, default=software.SYFT_TIMEOUT_MIN, metavar="MIN",
                    help=t("Zeitlimit fuer syft in Minuten (Standard: 60, 0 = unbegrenzt)"))
    ap.add_argument("--secrets-tool", choices=["auto", "gitleaks", "builtin"], default="auto")
    ap.add_argument("--lang", choices=list(LANG_CHOICES), default=DEFAULT_LANG,
                    help=t("Sprache von report.md, CSV-Werten und Konsole (Standard: de; auto = aus LANGUAGE/LC_ALL/"
                           "LC_MESSAGES/LANG, sonst en); CBOM und summary.json sind sprachneutral"))
    ap.add_argument("--version", action="version", version="pqc-inventory " + __version__)
    return ap


def main(argv=None):
    import sys
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["diff"]:              # pqc-inventory diff ALT NEU: zwei Scans vergleichen (pqcinv/diff.py)
        from .diff import main as diff_main
        return diff_main(argv[1:])
    if argv[:1] == ["merge"]:             # pqc-inventory merge SCAN...: Scans mehrerer Hosts zusammenfuehren (merge.py)
        from .merge import main as merge_main
        return merge_main(argv[1:])
    if argv[:1] == ["ssh"]:               # pqc-inventory ssh HOST...: Scan per SSH auf mehreren Hosts (sshrun.py, 0016)
        from .sshrun import main as ssh_main
        return ssh_main(argv[1:])
    args = build_parser(Translator(_requested_lang(argv))).parse_args(argv)
    args.lang_auto = args.lang == AUTO
    args.lang = resolve_lang(args.lang)
    t = Translator(args.lang)
    if args.image is not None:
        if os.path.realpath(args.root) != "/":
            build_parser(t).error(t("--image und --root schliessen sich aus"))
        if args.image_max_gb < 1:
            build_parser(t).error(t("--image-max-gb muss mindestens 1 sein"))
        return _scan_image(args, t)
    if args.image_ref or args.platform:
        build_parser(t).error(t("--image-ref und --platform gelten nur mit --image"))
    if not os.path.isdir(args.root):
        build_parser(t).error(t("--root %s ist kein Verzeichnis", args.root))
    from .ociimage import looks_like_image
    if os.path.realpath(args.root) != "/" and looks_like_image(args.root):
        build_parser(t).error(t("--root %s ist ein Image-Archiv/OCI-Layout, kein Root-Dateisystem: --image %s "
                                "verwenden", args.root, args.root))
    return _scan(args, t, args.root)


def _scan_image(args, t):
    """--image (0013): unpack into a private temp directory, scan it like --root, always remove it."""
    import shutil
    import sys
    import tempfile
    import signal
    from .ociimage import ImageError, unpack

    def _terminate(signum, frame):          # SIGTERM/SIGHUP (timeout, CI cancel): leave through the finally below
        raise SystemExit(128 + signum)
    old_handlers = {}
    for sig in (signal.SIGTERM, getattr(signal, "SIGHUP", None)):
        if sig is not None:
            try:
                old_handlers[sig] = signal.signal(sig, _terminate)
            except (ValueError, OSError):   # not the main thread
                pass
    staging = tempfile.mkdtemp(prefix="pqcinv-image-")
    try:
        os.chmod(staging, 0o700)
        rootfs = os.path.join(staging, "rootfs")
        os.mkdir(rootfs, 0o700)
        print(t("[pqc-inventory] Entpacke Image %s ...", os.path.basename(os.path.abspath(args.image))), flush=True)
        try:
            info, meta, notes = unpack(args.image, rootfs, ref=args.image_ref, platform=args.platform,
                                       max_bytes=args.image_max_gb * 1024 ** 3, tmpdir=staging)
        except ImageError as ex:
            print("pqc-inventory: " + t(ex.msgid, *ex.args_), file=sys.stderr)
            return EXIT_IMAGE
        except OSError as ex:
            print("pqc-inventory: " + t("Image nicht entpackbar: %s", "%s" % (ex.strerror or ex)), file=sys.stderr)
            return EXIT_IMAGE
        return _scan(args, t, rootfs, fs_meta=meta, image=info, image_notes=notes)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
        for sig, h in old_handlers.items():
            signal.signal(sig, h)


def _safe_label(s):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("._") or "image"


def _scan(args, t, root, fs_meta=None, image=None, image_notes=()):
    image_mode = os.path.realpath(root) != "/"

    mods = [m.strip() for m in args.modules.split(",") if m.strip()]
    mods = [m for m in mods if m not in args.skip.split(",")]
    if image:
        host = _safe_label(image.get("ref") or image.get("source") or "image")
    else:
        host = os.path.basename(os.path.abspath(root).rstrip("/")) or "rootfs" if image_mode else socket.gethostname()
    out = args.out or "pqc-inventory-%s-%s" % (host, datetime.datetime.now().strftime("%Y%m%d-%H%M%S"))
    split = lambda s: [p for p in s.split(",") if p] if s else None
    ctx = Context(out, roots=None, max_file_mb=args.max_file_mb, probe_network=not (args.no_probe or image_mode),
                  lang=args.lang, root=root, fs_meta=fs_meta, image=image)
    if image:
        ctx.note("Image-Scan von %s (%s, %s, %d Layer): offline entpackt in ein privates Temp-Verzeichnis, nichts aus "
                 "dem Image wird ausgefuehrt; Pfade sind Pfade im Image" %
                 (image.get("ref") or "-", image.get("source"), image.get("platform") or "?", image.get("layers", 0)))
        for n in image_notes:
            ctx.note(n)
    elif image_mode:
        ctx.note("Image-Scan von %s: offline, nichts aus dem Image wird ausgefuehrt; Pfade sind Pfade im Image, "
                 "Symlinks werden innerhalb des Images aufgeloest" % ctx.fs.root)
        if not ctx.is_root:
            ctx.note("Nicht als root gestartet: Dateien im Image, die nur root lesen darf (z. B. /etc/shadow, "
                     "private Schluessel), sind ggf. nicht sichtbar")
    elif not ctx.is_root:
        ctx.note("Nicht als root gestartet: /etc/shadow, fremde Home-Verzeichnisse, private Schluessel anderer "
                 "Benutzer und 'sshd -T' sind nicht vollstaendig sichtbar. Empfehlung: sudo pqc-inventory")
    if args.lang_auto:
        ctx.log(t("Sprache (--lang auto): %s", args.lang))
    t0 = time.time()
    system_info(ctx)
    ctx.log("Ausgabe nach %s" % ctx.out)
    configs.build_path_refs(ctx)          # fuer die Zuordnung Schluessel -> Programm
    steps = [("libs", lambda: software.scan_libraries(ctx)),
             ("sbom", lambda: software.scan_syft(ctx, max(0, args.syft_timeout))),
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
    skipped = sorted(p for p in ctx.fs.skipped_outputs
                     if not ctx.live or not (p == ctx.out or p.startswith(ctx.out.rstrip("/") + "/")))
    if skipped:
        ctx.note("Fruehere pqc-inventory-Ausgaben nicht gescannt (%d): %s" % (len(skipped), ", ".join(skipped)))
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
        json.dump(dict(s, host=ctx.inv.system.get("hostname", host), seconds=round(time.time() - t0)), f,
                  indent=2, ensure_ascii=False)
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
