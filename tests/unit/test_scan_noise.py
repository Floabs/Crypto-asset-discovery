"""Change 0018: findings of a scan of a real workstation - inflated priorities, a comment read as configuration, a
failed syft run without a reason. All fixtures are synthetic."""
import csv
import json
import os
import subprocess
import sys

import pytest
from conftest import ROOT, need

from pqcinv import diff, output
from pqcinv.core import failure_reason
from pqcinv.scanners import configs, keys, secrets, software


# ------------------------------------------------------------------------------------------------ helpers
def secret_assets(ctx):
    return {(a["path"], a["name"]): a for a in ctx.inv.assets if a["kind"] == "secret"}


def fake_gitleaks(ctx, monkeypatch, findings):
    """gitleaks that reports ``findings`` = [(path, line, rule id)] for the first directory."""
    def run(cmd, **kw):
        if cmd[0] == "gitleaks":
            with open(cmd[cmd.index("--report-path") + 1], "w") as f:
                json.dump([{"File": p, "StartLine": n, "RuleID": r, "Description": r} for p, n, r in findings], f)
        return ""
    monkeypatch.setattr(ctx, "run", run)
    monkeypatch.setattr(ctx, "have", lambda t: t == "gitleaks")


def openssl(*args):
    subprocess.run(["openssl"] + list(args), check=True, capture_output=True)


def make_cert(d, name, *extra, key=None):
    """Self-signed certificate; returns its PEM. ``key``: reuse one key, generating a key per certificate is slow."""
    crt = d / (name + ".crt")
    openssl("req", "-x509", "-new", "-key", str(key), "-out", str(crt), "-subj", "/CN=" + name, *extra)
    pem = crt.read_text()
    os.unlink(str(crt))
    return pem


@pytest.fixture
def rsa_key(tmp_path):
    k = tmp_path / "gen.pem"
    openssl("genrsa", "-out", str(k), "1024")       # < 2048 bits: classically broken, P1 outside a trust store
    return k


def certs(ctx):
    return {a["name"]: a for a in ctx.inv.assets if a["kind"] == "certificate"}


# ------------------------------------------------------------------------------------------------ secrets
def test_one_finding_per_file_and_rule_with_all_lines(ctx, tmp_path):
    root = tmp_path / "srv"
    root.mkdir()
    env = root / "app.env"
    env.write_text("".join("K%d_PASSWORD=Sup3rS3cret%d\n" % (i, i) for i in range(60)) + "AWS=AKIAIOSFODNN7EXAMPL3\n")
    secrets.scan_secrets(ctx, [str(root)], tool="builtin")
    found = secret_assets(ctx)
    assert set(found) == {(str(env), "Passwort-Zuweisung"), (str(env), "AWS Access Key")}
    pw = found[(str(env), "Passwort-Zuweisung")]
    assert pw["count"] == 60 and pw["line"] == 1 and pw["lines"] == list(range(1, 61))
    output.prioritize(ctx)
    c = [c for c in output.build_cbom(ctx)["components"] if c["bom-ref"] == pw["ref"]][0]
    props = {p["name"]: p["value"] for p in c["properties"]}
    assert props["pqc:count"] == "60" and props["pqc:line"] == "1" and props["pqc:lines"].endswith("49, 50 ...")
    assert "| 60 | 1, 2, 3, 4, 5 ... |" in output.build_report(ctx, "cbom.cdx.json")


def test_gitleaks_and_builtin_share_findings_and_lines(ctx, tmp_path, monkeypatch):
    env = tmp_path / "srv" / "app.env"
    env.parent.mkdir()
    env.write_text("api_key=0123456789abcdef\nDB_PASSWORD=Sup3rS3cretPw!\n")
    # the same match twice (overlapping rules/columns) counts once, line 1 is not reported again by the built-in rules
    fake_gitleaks(ctx, monkeypatch, [(str(env), 1, "generic-api-key"), (str(env), 1, "generic-api-key")])
    secrets.scan_secrets(ctx, [str(env.parent)])
    f = secret_assets(ctx)
    assert {k[1]: a["lines"] for k, a in f.items()} == {"generic-api-key": [1], "Passwort-Zuweisung": [2]}


def test_guessing_rule_is_p2_only_in_configuration_files(ctx, tmp_path, monkeypatch):
    d = tmp_path / "srv"
    d.mkdir()
    names = {"app.env": 2, "listing.txt": 3, "inventory.cdx.json": 4, "sbom.json": 4, "data.json": 2}
    for n in names:
        (d / n).write_text("x\n")
        os.chmod(str(d / n), 0o644)
    (d / "inventory.cdx.json").write_text('{"$schema": "x", "bomFormat": "CycloneDX", "components": []}')
    (d / "sbom.json").write_text('{"spdxVersion": "SPDX-2.3"}')
    hits = [(str(d / n), 1, "generic-api-key") for n in names]
    hits += [(str(d / "listing.txt"), 2, "github-pat"), (str(d / "sbom.json"), 2, "github-pat")]
    fake_gitleaks(ctx, monkeypatch, hits)
    secrets.scan_secrets(ctx, [str(d)], tool="gitleaks")
    output.prioritize(ctx)
    f = secret_assets(ctx)
    assert {n: f[(str(d / n), "generic-api-key")]["priority"] for n in names} == names
    # a rule that recognises a token format is never downgraded by the kind of file
    assert f[(str(d / "listing.txt"), "github-pat")]["priority"] == 2
    assert f[(str(d / "sbom.json"), "github-pat")]["priority"] == 2


def test_download_caches_are_left_out_and_named(ctx, tmp_path, monkeypatch):
    h = str(tmp_path / "home")
    third = [h + p for p in ("/go/pkg/mod/github.com/x/y@v1.2.3/a.go", "/go/pkg/mod/cache/download/z.txt",
                             "/.cargo/registry/src/idx/c-1.0/k.rs", "/.m2/repository/g/a/1/a.xml",
                             "/app/node_modules/m/index.js", "/a\nb/node_modules/m/x.js")]
    own = [h + p for p in ("/.m2/settings.xml", "/.cargo/credentials.toml", "/src/pkg/mod/app.env",
                           "/src/pkg/mod/user@example.org/app.env")]
    fake_gitleaks(ctx, monkeypatch, [(p, 1, "github-pat") for p in third + own])
    os.makedirs(h)
    secrets.scan_secrets(ctx, [h], tool="gitleaks")
    assert {p for p, _ in secret_assets(ctx)} == set(own)
    note = [n for n in ctx.notes if n.startswith("Secret-Suche:")]
    assert len(note) == 1 and "(5)" in note[0]
    for c in ("/go/pkg/mod", "/.cargo/registry", "/.m2/repository", "/app/node_modules"):
        assert h + c in note[0]


def test_failed_gitleaks_is_noted_and_never_reuses_a_report(ctx, tmp_path, monkeypatch):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir(), b.mkdir()

    def run(cmd, result=None, **kw):
        if str(a) in cmd:
            open(cmd[cmd.index("--report-path") + 1], "w").write("[{truncated")
        result.update(rc=1, stderr="x\nunknown flag: --foo\n", error="")
        return ""
    monkeypatch.setattr(ctx, "run", run)
    assert secrets.scan_gitleaks(ctx, [str(a), str(b)], secrets.SecretFindings(ctx)) == 0
    assert [n for n in ctx.notes if "gitleaks lieferte kein Ergebnis" in n and "unknown flag" in n][1:]


# ------------------------------------------------------------------------------------------------ CA bundles
@need("openssl")
def test_ca_bundle_outside_the_store_is_a_trust_anchor(ctx, tmp_path, rsa_key):
    app = tmp_path / "opt" / "app"
    app.mkdir(parents=True)
    pems = [make_cert(tmp_path, "root%d" % i, key=rsa_key) for i in range(11)]
    leaf = make_cert(tmp_path, "leaf", "-addext", "basicConstraints=critical,CA:FALSE", key=rsa_key)
    (app / "cacert.pem").write_text("".join(pems))
    (app / "chain.pem").write_text("".join(make_cert(tmp_path, "chain%d" % i, key=rsa_key) for i in range(4)))
    (app / "server.crt").write_text(leaf)
    keys.scan_keys(ctx, [str(app)])
    output.prioritize(ctx)
    c = certs(ctx)
    assert all(c["root%d" % i]["ca_store"] and c["root%d" % i]["priority"] == 4 for i in range(11))
    assert not c["leaf"]["ca_store"] and c["leaf"]["priority"] == 1
    assert not any(c["chain%d" % i]["ca_store"] for i in range(4)), "a short chain is no CA bundle"
    assert [n for n in ctx.notes if str(app / "cacert.pem") + " [0/11]" in n]


@need("openssl")
def test_bundle_with_private_key_is_not_a_trust_store(ctx, tmp_path, rsa_key):
    d = tmp_path / "opt"
    d.mkdir()
    pems = [make_cert(tmp_path, "r%d" % i, key=rsa_key) for i in range(10)]
    (d / "all.pem").write_text("".join(pems) + rsa_key.read_text())
    keys.scan_keys(ctx, [str(d)])
    assert not any(a["ca_store"] for a in certs(ctx).values())


@need("openssl")
@pytest.mark.parametrize("first", ["bundle", "service"])
def test_certificate_configured_for_a_service_stays_in_use(ctx, tmp_path, rsa_key, first):
    d = tmp_path / "opt"
    d.mkdir()
    pems = [make_cert(tmp_path, "r%d" % i, key=rsa_key) for i in range(10)]
    names = {"bundle": "a" if first == "bundle" else "b", "service": "b" if first == "bundle" else "a"}
    for sub in ("a", "b"):
        (d / sub).mkdir()
    (d / names["bundle"] / "cas.pem").write_text("".join(pems))
    srv = d / names["service"] / "server.pem"
    srv.write_text(pems[3])
    ctx.path_refs = {str(srv): [("/etc/nginx/nginx.conf", "nginx")]}
    ks = keys.KeyScanner(ctx)
    ks.scan([str(d / "a"), str(d / "b")])
    output.prioritize(ctx)
    c = certs(ctx)
    assert c["r3"]["priority"] == 1 and "nginx (/etc/nginx/nginx.conf)" in c["r3"]["used_by"]
    assert c["r4"]["priority"] == 4


@need("openssl")
def test_expired_broken_certificate_is_p1_only_in_use(ctx, tmp_path):
    def cert(name, **kw):
        base = dict(path="/srv/%s.pem" % name, algorithms=["RSA-1024"], flags=["abgelaufen"], used_by=[])
        base.update(kw)
        return ctx.inv.add("certificate", name, key=("cert", name), **base)
    unused, home = cert("a"), cert("b", used_by=["Benutzer alice"])
    used, valid, live = cert("c", used_by=["nginx (/etc/nginx/x)"]), cert("d", flags=[]), cert("e", in_use=True)
    output.prioritize(ctx)
    assert [a["priority"] for a in (unused, home, used, valid, live)] == [3, 3, 1, 1, 1]
    assert unused["priority_reason"] == output.WHY_EXPIRED_UNUSED


def test_directory_named_certificates_is_no_python_ca_store():
    assert not any(x in "/opt/app/certificates/server.pem" for x in keys.CA_STORE_HINTS)
    assert any(x in "/usr/lib/python3/dist-packages/certifi/cacert.pem" for x in keys.CA_STORE_HINTS)


def test_key_material_in_module_cache_is_test_material():
    cache = "/home/a/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.11.linux-amd64/src/crypto/x509/root_key.pem"
    assert keys.is_test_material(cache)
    assert not keys.is_test_material("/home/a/src/pkg/mod/server.pem")
    assert not keys.is_test_material("/home/a/.ssh/id_rsa")


# ------------------------------------------------------------------------------------------------ comments
def test_directive_named_in_a_comment_is_not_configuration(ctx, tmp_path, monkeypatch):
    conf = ("# configuration file /etc/nginx/nginx.conf:\nssl_protocols TLSv1.2 TLSv1.3; # Dropping SSLv3, don't\n"
            "server {\n\t# Read up on ssl_ciphers to ensure a secure configuration.\n\t# See: https://x.example/765782\n"
            "\t#ssl_ecdh_curve secp384r1;\n\tlisten 80;\n}\n")
    calls = []

    def run(cmd, **kw):
        calls.append(cmd)
        return conf if cmd == ["nginx", "-T"] else ""
    monkeypatch.setattr(ctx, "have", lambda t: t in ("nginx", "openssl"))
    monkeypatch.setattr(ctx, "run", run)
    configs.scan_tls_configs(ctx)
    a = [a for a in ctx.inv.assets if a["name"] == "nginx TLS"][0]
    assert a["extra"]["protocols"] == ["TLSv1.2 TLSv1.3"] and a["extra"]["cipher_spec"] == []
    assert a["kex"] == [] and a["algorithms"] == []
    # an Apache installed on the test machine may resolve a cipher list of its own
    assert not [c for c in calls if c[:2] == ["openssl", "ciphers"] and "ensure" in c[-1]]


@pytest.mark.parametrize("text,want", [
    ("ssl_ciphers HIGH; # x", "ssl_ciphers HIGH; "),
    ("a{#c\n}", "a{\n}"),
    ("return 301 /a#frag;", "return 301 /a#frag;"),
    ('add_header X "a # b"; ssl_ciphers HIGH;', 'add_header X "a # b"; ssl_ciphers HIGH;'),
    ("# don't\nssl_ciphers 'A # B';", "\nssl_ciphers 'A # B';"),
])
def test_strip_comments(text, want):
    assert configs.strip_comments(text) == want


# ------------------------------------------------------------------------------------------------ syft
def _fake_tool(tmp_path, monkeypatch, name, body):
    d = tmp_path / "bin"
    d.mkdir(exist_ok=True)
    (d / name).write_text("#!/bin/sh\n" + body)
    os.chmod(str(d / name), 0o755)
    monkeypatch.setenv("PATH", str(d) + os.pathsep + os.environ["PATH"])


@pytest.mark.parametrize("end,reason", [
    ("echo 'cannot catalog: no space left' >&2; exit 1", "Exit-Code 1: cannot catalog: no space left"),
    ("kill -9 $$", "SIGKILL), vermutlich zu wenig Arbeitsspeicher"),
    ("exit 0", "Exit-Code 0"),
])
def test_failed_syft_names_the_reason(ctx, tmp_path, monkeypatch, end, reason):
    # syft creates the output file first: a crash leaves 0 bytes behind
    _fake_tool(tmp_path, monkeypatch, "syft",
               'for a; do case "$a" in cyclonedx-json=*) : > "${a#cyclonedx-json=}";; esac; done\n' + end + "\n")
    software.scan_syft(ctx)
    note = [n for n in ctx.notes if n.startswith("syft lieferte keine SBOM")]
    assert len(note) == 1 and reason in note[0], ctx.notes
    assert not os.path.exists(os.path.join(ctx.raw, "sbom", "syft.cdx.json"))
    log = open(os.path.join(ctx.out, "commands.log")).read()
    if "exit 1" in end:
        assert "#   -> Exit-Code 1" in log
        assert "no space left" in open(os.path.join(ctx.raw, "sbom", "syft-stderr.txt")).read()


def test_failure_reason_is_translated():
    from pqcinv.i18n import Translator
    t = Translator("en")
    note = "syft lieferte keine SBOM (%s) - Krypto-Pakete aus pip/npm/Maven/Go nur per Dateisystem-Heuristik erfasst"
    assert "(killed by the system (SIGKILL), probably out of memory)" in t.text(note % failure_reason({"rc": -9}))
    assert "time limit exceeded" in t.text(note % failure_reason({"error": "timeout"}))
    assert "exit code 2: boom" in t.text(note % failure_reason({"rc": 2, "stderr": "a\nboom\n"}))


def test_failure_reason_picks_the_error_line_without_control_characters():
    err = "\x1b[31mError: unknown command \"dir\"\x1b[0m\x07\nRun 'gitleaks --help' for usage.\n"
    assert failure_reason({"rc": 1, "stderr": err}) == 'Exit-Code 1: Error: unknown command "dir"'


def test_run_reports_timeout_and_missing_tool(ctx):
    res = {}
    ctx.run(["sh", "-c", "echo why >&2; sleep 5"], timeout=1, result=res)
    assert res["rc"] is None and res["error"] == "timeout" and "why" in res["stderr"]
    ctx.run(["pqc-no-such-tool"], result=res)
    assert res["rc"] is None and "pqc-no-such-tool" in res["error"] and res["stderr"] == ""


# ------------------------------------------------------------------------------------------------ diff old/new
def _bom(comps):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": comps, "metadata": {}}


def _old_secret(path, line, prio="P2 hoch", name="generic-api-key"):
    return {"type": "cryptographic-asset", "bom-ref": "secret:%s-%d-%s" % (path, line, name), "name": name,
            "cryptoProperties": {"assetType": "related-crypto-material"},
            "evidence": {"occurrences": [{"location": path}]},
            "properties": [{"name": "pqc:status", "value": "unknown"}, {"name": "pqc:priority", "value": prio}, {"name": "pqc:line", "value": str(line)}]}


def test_diff_folds_line_findings_of_older_scans(ctx, tmp_path, monkeypatch):
    d = tmp_path / "srv"
    d.mkdir()
    kept, new = d / "kept.env", d / "new.env"
    for f in (kept, new):
        f.write_text("x\n")
        os.chmod(str(f), 0o644)
    fake_gitleaks(ctx, monkeypatch, [(str(kept), n, "generic-api-key") for n in (1, 2, 3)] + [(str(new), 1, "generic-api-key")])
    secrets.scan_secrets(ctx, [str(d)], tool="gitleaks")
    output.prioritize(ctx)
    old = _bom([_old_secret(str(kept), n) for n in (1, 2, 3)] + [_old_secret("/srv/gone.txt", n) for n in range(1, 40)])
    doc = diff.compare(diff.extract("old", old), diff.extract("new", output.build_cbom(ctx)))
    assert {(e["change"], e["location"]) for e in doc["findings"]} == {("removed", "/srv/gone.txt"), ("added", str(new))}
    assert doc["summary"]["unchanged"] == 1 and doc["summary"]["regressions"] == 1
    # priority counts stay those of each scan's own summary
    assert doc["summary"]["by_priority"]["old"]["P2"] == 42 and doc["summary"]["by_priority"]["new"]["P2"] == 2


def test_diff_folding_keeps_the_worst_line_and_fleet_hosts_apart():
    comps = [_old_secret("/a.env", 1, "P4 niedrig"), _old_secret("/a.env", 2, "P2 hoch"), _old_secret("/a.env", 3, "P4 niedrig"),
             _old_secret("web1:/a.env", 1), _old_secret("web2:/a.env", 1)]
    _, f, _, _ = diff.extract("x", _bom(comps))
    assert sorted((x["location"], x["priority"]) for x in f.values()) == [("/a.env", 2), ("web1:/a.env", 2), ("web2:/a.env", 2)]
    assert [x["attrs"]["pqc:count"] for x in f.values() if x["location"] == "/a.env"] == ["3"]


# ------------------------------------------------------------------------------------------------ whole program
@need("openssl")
@pytest.mark.parametrize("lang", ["de", "en"])
def test_cli_end_to_end(tmp_path, lang):
    home = tmp_path / "home"
    mod = home / "go" / "pkg" / "mod" / "example.org" / "m@v1.0.0"
    mod.mkdir(parents=True)
    (mod / "app.env").write_text("DB_PASSWORD=Sup3rS3cretMod\n")
    (home / "app.env").write_text("DB_PASSWORD=Sup3rS3cretApp\nMAIL_PASSWORD=Sup3rS3cretMail\n")
    out = tmp_path / "out"
    r = subprocess.run([sys.executable, "-m", "pqcinv", "-o", str(out), "-m", "keys,secrets", "--key-paths", str(home),
                        "--secret-paths", str(home), "--secrets-tool", "builtin", "--no-probe", "--lang", lang],
                       cwd=ROOT, capture_output=True, text=True, timeout=300)
    assert r.returncode in (0, 2), r.stdout + r.stderr
    rows = list(csv.DictReader((out / "findings.csv").open(), delimiter=";"))
    assert [(x["path"], x["count"]) for x in rows if x["kind"] == "secret"] == [(str(home / "app.env"), "2")]
    report = (out / "report.md").read_text()
    assert str(home / "go" / "pkg" / "mod") in report
    assert ("Secret search: package" if lang == "en" else "Secret-Suche: Paket-") in report
    sarif = json.loads((out / "findings.sarif").read_text())
    assert [x["locations"][0]["physicalLocation"]["region"]["startLine"] for x in sarif["runs"][0]["results"]] == [1]


# ------------------------------------------------------------------------------------------------ review gate
@need("openssl")
def test_live_certificate_is_in_use_wherever_its_file_lies(ctx, tmp_path, rsa_key):
    from pqcinv.scanners import runtime
    d = tmp_path / "opt"
    d.mkdir()
    pems = [make_cert(tmp_path, "r%d" % i, key=rsa_key) for i in range(10)]
    (d / "peers.pem").write_text("".join(pems))
    keys.scan_keys(ctx, [str(d)])
    runtime._inventory_cert(ctx, pems[2], "127.0.0.1", 443)
    c = certs(ctx)
    c["r2"]["flags"].append("abgelaufen")
    output.prioritize(ctx)
    assert c["r2"]["priority"] == 1 and not c["r2"]["ca_store"] and c["r3"]["priority"] == 4


@need("openssl")
@pytest.mark.parametrize("form", ["der", "symlink"])
def test_configured_der_file_and_symlink_count_as_use(ctx, tmp_path, rsa_key, form):
    d = tmp_path / "opt"
    (d / "a").mkdir(parents=True)
    (d / "b").mkdir()
    pems = [make_cert(tmp_path, "r%d" % i, key=rsa_key) for i in range(10)]
    (d / "a" / "cas.pem").write_text("".join(pems))
    (d / "b" / "one.pem").write_text(pems[1])
    ref = d / "b" / "live.der"
    if form == "der":
        openssl("x509", "-in", str(d / "b" / "one.pem"), "-outform", "DER", "-out", str(ref))
    else:
        ref.symlink_to("one.pem")
    ctx.path_refs = {str(ref): [("/etc/nginx/nginx.conf", "nginx")]}
    keys.scan_keys(ctx, [str(d / "a"), str(d / "b")])
    output.prioritize(ctx)
    c = certs(ctx)
    assert c["r1"]["priority"] == 1 and c["r1"]["used_by"] == ["nginx (/etc/nginx/nginx.conf)"]


@need("openssl")
@pytest.mark.parametrize("order", ["ab", "ba"])
def test_bundle_member_does_not_depend_on_read_order(ctx, tmp_path, rsa_key, order):
    for sub in "ab":
        (tmp_path / "opt" / sub).mkdir(parents=True)
    pems = [make_cert(tmp_path, "r%d" % i, key=rsa_key) for i in range(10)]
    (tmp_path / "opt" / "a" / "cas.pem").write_text("".join(pems))
    (tmp_path / "opt" / "b" / "root.pem").write_text(pems[0])
    keys.scan_keys(ctx, [str(tmp_path / "opt" / s) for s in order])
    output.prioritize(ctx)
    assert {a["priority"] for a in certs(ctx).values()} == {4}


def test_recognised_format_replaces_the_guess_of_gitleaks(ctx, tmp_path, monkeypatch):
    d = tmp_path / "srv"
    d.mkdir()
    f = d / "client.py"
    f.write_text('api_key = "ghp_' + "a1B2" * 9 + '"\nother_key = "0123456789abcdef"\n')
    os.chmod(str(f), 0o644)
    fake_gitleaks(ctx, monkeypatch, [(str(f), 1, "generic-api-key"), (str(f), 2, "generic-api-key")])
    secrets.scan_secrets(ctx, [str(d)])
    output.prioritize(ctx)
    got = {k[1]: (a["lines"], a["priority"]) for k, a in secret_assets(ctx).items()}
    assert got == {"GitHub Token": ([1], 2), "generic-api-key": ([2], 3)}


def test_settings_files_and_sbom_markers(ctx, tmp_path):
    for p in ("/home/a/.bashrc", "/srv/www/settings.py", "/srv/www/wp-config.php", "/srv/x.tfvars", "/etc/chromium.d/apikeys"):
        assert secrets.SETTINGS_LIKE.search(p), p
    for p in ("/home/a/notes.txt", "/srv/client.py", "/home/a/log.jsonl"):
        assert not secrets.SETTINGS_LIKE.search(p) and not secrets.CONFIG_LIKE.search(p), p
    late, tag, app = tmp_path / "late.json", tmp_path / "x.spdx", tmp_path / "app.json"
    late.write_text('{"packages": "%s",\n"spdxVersion": "SPDX-2.3"}' % ("x" * 200000))
    tag.write_text("SPDXVersion: SPDX-2.3\n")
    app.write_text('{"a": "%s"}' % ("x" * 100))
    out = secrets.SecretFindings(ctx)
    assert [out._is_sbom(str(p)) for p in (late, tag, app)] == [True, True, False]


def test_url_credentials_in_an_sbom_stay_p2(ctx, tmp_path):
    f = tmp_path / "app.cdx.json"
    f.write_text('{"bomFormat": "CycloneDX",\n"url": "https://deploy:S3cretPw99@nexus.example.org/repo"}\n')
    os.chmod(str(f), 0o644)
    secrets.scan_secrets(ctx, [str(tmp_path)], tool="builtin")
    output.prioritize(ctx)
    assert secret_assets(ctx)[(str(f), "Zugangsdaten in URL")]["priority"] == 2


def test_incomplete_gitleaks_result_is_noted(ctx, tmp_path, monkeypatch):
    def run(cmd, result=None, **kw):
        open(cmd[cmd.index("--report-path") + 1], "w").write("[]")
        result.update(rc=1, stderr="ERR failed to scan directory", error="")
        return ""
    monkeypatch.setattr(ctx, "run", run)
    secrets.scan_gitleaks(ctx, [str(tmp_path)], secrets.SecretFindings(ctx))
    assert [n for n in ctx.notes if "unvollstaendig (Exit-Code 1: ERR failed" in n]


def test_notes_cannot_control_the_terminal_or_forge_log_lines(ctx, capsys):
    ctx.note("Pfad /home/x\x1b[2J\n$ rm -rf /\x9b1m")
    ctx.cmdlog.flush()
    log = open(os.path.join(ctx.out, "commands.log")).read()
    for text in (capsys.readouterr().out, log, ctx.notes[0] + "\n"):
        assert "\x1b" not in text and "\x9b" not in text and text.count("\n") == 1


@pytest.mark.parametrize("piece", ['\\"', '"', " '", ' "\\', "# ", "a'b "])
def test_strip_comments_is_linear(piece):
    import time
    t = time.time()
    configs.strip_comments(piece * 200000)
    assert time.time() - t < 5


def test_stale_syft_sbom_is_not_reused(ctx, tmp_path, monkeypatch):
    os.makedirs(os.path.join(ctx.raw, "sbom"))
    open(os.path.join(ctx.raw, "sbom", "syft.cdx.json"), "w").write('{"components": [{"name": "openssl", "purl": "pkg:npm/openssl"}]}')
    _fake_tool(tmp_path, monkeypatch, "syft", "exit 1\n")
    software.scan_syft(ctx)
    assert not ctx.inv.libraries and [n for n in ctx.notes if n.startswith("syft lieferte keine SBOM")]


def test_diff_command_accepts_older_scans_and_reports_added_secrets(tmp_path):
    def new(count):
        c = _old_secret("/a.env", 1)
        c["bom-ref"] = diff._secret_ref("generic-api-key", "/a.env")
        c["properties"].append({"name": "pqc:count", "value": str(count)})
        return _bom([c])
    docs = {"old": _bom([_old_secret("/a.env", n) for n in (1, 2, 3)]), "same": new(3), "more": new(4), "less": new(1)}
    for k, v in docs.items():
        (tmp_path / k).write_text(json.dumps(v))

    def run(a, b):
        return subprocess.run([sys.executable, "-m", "pqcinv", "diff", str(tmp_path / a), str(tmp_path / b), "--json"],
                              cwd=ROOT, capture_output=True, text=True, timeout=60)
    r = run("old", "same")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["summary"]["unchanged"] == 1
    assert run("old", "more").returncode == 1 and run("same", "more").returncode == 1
    assert run("more", "less").returncode == 0


def test_live_syft_excludes_are_relative_to_the_scanned_directory(ctx, monkeypatch):
    # syft rejects "/proc/**" and then writes no SBOM at all
    calls = []
    monkeypatch.setattr(ctx, "have", lambda t: t == "syft")
    monkeypatch.setattr(ctx, "run", lambda cmd, **kw: calls.append(cmd) or "")
    software.scan_syft(ctx)
    cmd = calls[0]
    excl = [cmd[i + 1] for i, a in enumerate(cmd) if a == "--exclude"]
    assert ctx.live and cmd[2] == "dir:/"
    assert excl and all(e.startswith(("./", "*/", "**/")) and not e.startswith(".//") for e in excl), excl
    assert "./proc/**" in excl and "." + os.path.realpath(ctx.out) + "/**" in excl
    assert "**/cbom.cdx.json" in excl         # earlier scans are not installed packages


def test_syft_sbom_adds_only_language_packages(ctx, tmp_path, monkeypatch):
    comps = [{"type": "library", "name": "node-forge", "version": "1.3.1", "purl": "pkg:npm/node-forge@1.3.1",
              "properties": [{"name": "syft:location:0:path", "value": "srv/app/package-lock.json"}]},
             {"type": "library", "name": "node-forge", "version": "0.10.0", "purl": "pkg:npm/node-forge@0.10.0"},
             {"type": "library", "name": "github.com/cloudflare/circl", "version": "v1.3.7",
              "purl": "pkg:golang/github.com/cloudflare/circl@v1.3.7"},
             {"type": "file", "name": "/usr/lib/libssl.so.3"}]
    comps += [{"type": "library", "name": "openssl", "version": "3", "purl": "pkg:%s/x/openssl@3" % e}
              for e in ("deb", "rpm", "alpm", "apk")]
    (tmp_path / "bom.json").write_text(json.dumps({"components": comps}))
    _fake_tool(tmp_path, monkeypatch, "syft", 'for a; do case "$a" in cyclonedx-json=*) '
               'cat %s > "${a#cyclonedx-json=}";; esac; done\n' % (tmp_path / "bom.json"))
    software.scan_syft(ctx)
    assert set(ctx.inv.libraries) == {"node-forge (npm)", "github.com/cloudflare/circl (golang)"}
    assert ctx.inv.libraries["node-forge (npm)"]["versions"] == {"node-forge": "0.10.0, 1.3.1"}
    assert "/srv/app/package-lock.json" in ctx.inv.libraries["node-forge (npm)"]["paths"]


# ------------------------------------------------------------------------------------------------ 0019
def test_syft_runs_offline_and_bounded(ctx, monkeypatch):
    # the defaults start `go list` per go.mod: hours on a developer machine, downloads into the module cache
    calls = []
    monkeypatch.setattr(ctx, "have", lambda t: t == "syft")
    monkeypatch.setattr(ctx, "run", lambda cmd, **kw: calls.append((cmd, kw)) or "")
    software.scan_syft(ctx)
    cmd, kw = calls[0]
    env = kw["env"]
    assert env["SYFT_GOLANG_USE_PACKAGES_LIB"] == "false" and env["GOPROXY"] == "off"
    assert env["SYFT_CACHE_DIR"].startswith(ctx.tmp)            # nothing is written into the user's home
    assert kw["timeout"] == 3600 and kw["progress"] == "syft"
    assert "./usr/share/doc/**" in cmd and "**/go/pkg/mod/**" in cmd


def test_syft_cache_patterns_match_the_download_caches():
    for d in software.SYFT_CACHES:
        f = "/home/a/" + d + ("/cache/x/y" if d == "go/pkg/mod" else "/x/y")
        assert secrets.cache_dir(f) or "containers" in d, d


def test_slow_tool_shows_progress_and_stops(ctx, monkeypatch, capsys):
    from pqcinv import core
    monkeypatch.setattr(core, "HEARTBEAT", 0.2)
    res = {}
    ctx.run(["sleep", "5"], timeout=1, result=res, progress="syft")
    out = capsys.readouterr().out
    assert res["error"] == "timeout" and "syft laeuft noch" in out
    assert "laeuft noch" not in open(os.path.join(ctx.out, "commands.log")).read()


def test_diff_output_is_not_scanned(ctx, tmp_path):
    out, mixed = tmp_path / "vergleich", tmp_path / "project"
    for d in (out, mixed):
        d.mkdir()
        for n in ("diff.md", "diff.json"):
            (d / n).write_text("x")
    (mixed / ".env").write_text("x")
    seen = {os.path.join(dp, f) for dp, _, fns in ctx.fs.walk(str(tmp_path)) for f in fns}
    assert not [p for p in seen if p.startswith(str(out))]
    assert str(mixed / ".env") in seen             # diff -o into a used directory hides nothing
    assert ctx.fs.in_scan_output(str(out / "diff.json")) and not ctx.fs.in_scan_output(str(mixed / "diff.json"))
    assert str(out) in ctx.fs.skipped_outputs


def test_syft_time_limit_is_an_option(ctx, monkeypatch):
    seen = []
    monkeypatch.setattr(ctx, "have", lambda t: t == "syft")
    monkeypatch.setattr(ctx, "run", lambda cmd, **kw: seen.append(kw["timeout"]) or "")
    software.scan_syft(ctx, 90)
    software.scan_syft(ctx, 0)
    assert seen == [5400, None]


def test_progress_names_the_last_step_and_keeps_stderr(ctx, monkeypatch, capsys):
    from pqcinv import core
    monkeypatch.setattr(core, "HEARTBEAT", 0.4)
    res = {}
    ctx.run(["sh", "-c", "sleep 0.7; echo 'INFO task completed elapsed=1s task=java-archive-cataloger' >&2; sleep 0.6; "
             "echo last >&2; sleep 5"], timeout=2, result=res, progress="syft", step=software._syft_step)
    out = capsys.readouterr().out
    assert "liest das Dateisystem ein" in out and "zuletzt fertig: java-archive-cataloger" in out
    assert res["error"] == "timeout" and res["stderr"].endswith("last\n")      # nothing overwritten by the reader


def test_shared_mounts_are_left_out():
    text = ("/dev/sda2 / btrfs rw 0 0\nhost:/x /mnt/nfs nfs4 rw 0 0\nvmhgfs-fuse /mnt/hgfs fuse.vmhgfs-fuse rw 0 0\n"
            "share /media/my\\040share vboxsf rw 0 0\ngvfsd /run/user/1000/gvfs fuse.gvfsd-fuse rw 0 0\n"
            "/dev/sdb1 /data fuseblk rw 0 0\n")
    assert software.shared_mounts(text) == ["/media/my share", "/mnt/hgfs", "/mnt/nfs"]
