#!/bin/sh
# Runs inside a fresh distribution container (POSIX sh: Alpine has no bash).
#   /src  repository, read-only
#   /out  results for the host
# Usage: in-container.sh <family> <package-db> <purl-type>
set -eu
FAMILY=$1; PKGDB=$2; PURL=$3
step() { printf '\n=== %s\n' "$*"; }

if [ -n "${E2E_PRE:-}" ]; then step "E2E_PRE (local environment hook)"; sh -c "$E2E_PRE"; fi

step "install.sh (external tools: ${PQC_E2E_EXTERNAL:-0})"
mkdir -p /work
cp -r /src/install.sh /src/pqcinv /work/
if [ "${PQC_E2E_EXTERNAL:-0}" = 1 ]; then sh /work/install.sh; else sh /work/install.sh --no-external; fi
command -v pqc-inventory
PY=$(sed -n 's/^exec "\([^"]*\)".*/\1/p' /usr/local/bin/pqc-inventory)
"$PY" --version

step "fixtures (fresh throwaway keys)"
mkdir -p /srv/e2e/app /etc/e2e-tls /root/.ssh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out /srv/e2e/world-readable.key 2>/dev/null
chmod 0644 /srv/e2e/world-readable.key
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj "/CN=e2e.invalid" \
  -keyout /etc/e2e-tls/server.key -out /etc/e2e-tls/server.crt 2>/dev/null
chmod 0600 /etc/e2e-tls/server.key
ssh-keygen -q -t ed25519 -N "" -C e2e -f /root/.ssh/id_ed25519
printf 'AWS_ACCESS_KEY_ID=AKIAE2ETESTE2ETEST77\nDB_PASSWORD=E2eS3cretValue!\n' > /srv/e2e/app/.env
# only syft reads lock files: proves that its SBOM reaches the inventory
printf '%s\n' '{"name":"e2e","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"e2e","version":"1.0.0"},' \
  '"node_modules/node-forge":{"version":"1.3.1"}}}' > /srv/e2e/app/package-lock.json

step "service config fixtures (0009: databases, DNSSEC, Kubernetes, Kerberos KDC)"
sh /src/tests/distro/service-fixtures.sh

step "fake STARTTLS/plaintext mail services on loopback (0012)"
"$PY" /src/tests/distro/fake_starttls.py /etc/e2e-tls/server.crt /etc/e2e-tls/server.key /tmp/fake-ready &
FAKE=$!
i=0; while [ ! -f /tmp/fake-ready ] && [ $i -lt 50 ]; do sleep 0.2; i=$((i + 1)); done
[ -f /tmp/fake-ready ] || { echo "FAIL: fake mail services did not start"; exit 1; }

step "scan as root"
rc=0
pqc-inventory -o /out/scan ${PQC_E2E_SCAN_ARGS:-} || rc=$?
kill "$FAKE" 2>/dev/null || true
echo "exit code: $rc"
[ "$rc" -eq 2 ] || { echo "FAIL: expected exit code 2 (P1 finding), got $rc"; exit 1; }

step "scan as unprivileged user"
if command -v setpriv >/dev/null 2>&1; then
  mkdir -p /out/scan-user && chmod 0777 /out/scan-user
  urc=0
  setpriv --reuid=65534 --regid=65534 --clear-groups \
    pqc-inventory -o /out/scan-user -m libs,keys --key-paths /srv/e2e,/etc/e2e-tls --no-probe || urc=$?
  echo "exit code: $urc"
  [ "$urc" -eq 0 ] || [ "$urc" -eq 2 ] || { echo "FAIL: unprivileged scan exit code $urc"; exit 1; }
else
  echo "setpriv not available, unprivileged run skipped"
fi

step "assertions"
"$PY" /src/tests/distro/check_scan.py /out "$FAMILY" "$PKGDB" "$PURL"

step "diff: compare two scans (0006)"
mkdir -p /srv/e2e-diff
ssh-keygen -q -t ed25519 -N "" -C diff -f /srv/e2e-diff/id_ed25519
pqc-inventory -o /out/diff-a -m keys --key-paths /srv/e2e-diff --no-probe >/dev/null || true
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out /srv/e2e-diff/weak.key 2>/dev/null
chmod 0644 /srv/e2e-diff/weak.key
pqc-inventory -o /out/diff-b -m keys --key-paths /srv/e2e-diff --no-probe >/dev/null || true
drc=0; pqc-inventory diff /out/scan /out/scan >/dev/null || drc=$?
[ "$drc" -eq 0 ] || { echo "FAIL: diff of a scan with itself exited $drc, expected 0"; exit 1; }
drc=0; pqc-inventory diff /out/diff-a /out/diff-b -o /out/diff >/dev/null || drc=$?
[ "$drc" -eq 1 ] || { echo "FAIL: diff with a new P1 key exited $drc, expected 1 (regression)"; exit 1; }
grep -q '"name": "weak.key"' /out/diff/diff.json || { echo "FAIL: weak.key missing in diff.json"; exit 1; }
drc=0; pqc-inventory diff /out/diff-b /out/diff-a --lang en >/out/diff/reverse.md || drc=$?
[ "$drc" -eq 0 ] && grep -q '^## Removed findings (1)' /out/diff/reverse.md \
  || { echo "FAIL: reverse diff exited $drc or does not list the removed key"; exit 1; }
if [ -f /out/scan-user/cbom.cdx.json ]; then
  drc=0; pqc-inventory diff /out/scan /out/scan-user >/out/diff/root-vs-user.md || drc=$?
  { [ "$drc" -eq 0 ] || [ "$drc" -eq 1 ]; } && grep -q 'Unterschiedliche Rechte (root: ja / nein)' /out/diff/root-vs-user.md \
    || { echo "FAIL: root vs. unprivileged diff exited $drc or lacks the privileges caveat"; exit 1; }
fi
echo "diff checks passed"

step "merge: fleet of several scans (0010)"
# /out/scan, diff-a and diff-b share the host name -> labels + caveat; a copy of diff-a -> duplicate caveat
# (the same path twice is counted once silently);
# diff-b's world-readable 1024-bit key (P1) must reach the fleet CBOM, attributed to diff-b's label.
# run.sh validates /out/fleet/cbom.cdx.json against CycloneDX 1.6 on the runner.
cp -R /out/diff-a /out/diff-a-copy
mrc=0; pqc-inventory merge /out/scan /out/diff-a /out/diff-b /out/diff-a-copy /out/diff-a -o /out/fleet >/dev/null || mrc=$?
[ "$mrc" -eq 1 ] || { echo "FAIL: merge with a P1 key exited $mrc, expected 1"; exit 1; }
"$PY" - <<'PYEOF' || exit 1
import json
s = json.load(open("/out/fleet/summary.json"))
codes = sorted({c["code"] for c in s["caveats"]})
assert s["fleet"]["hosts"] == 3 and s["fleet"]["by_priority"]["P1"] >= 1, s["fleet"]
assert "duplicate_input" in codes and "same_hostname" in codes, codes
b = json.load(open("/out/fleet/cbom.cdx.json"))
weak = [c for c in b["components"] if c.get("name") == "weak.key"]
assert weak and any(p["name"] == "pqc:priority" and p["value"].startswith("P1") for p in weak[0]["properties"]), weak
refs = {c["bom-ref"] for c in b["components"]} | {b["metadata"]["component"]["bom-ref"]}
assert len(refs) == len(b["components"]) + 1, "duplicate bom-ref"
assert all(d["ref"] in refs and set(d.get("dependsOn", [])) <= refs for d in b["dependencies"]), "dangling ref"
print("merge summary ok: %(hosts)d hosts, %(findings)d findings" % s["fleet"])
PYEOF
mrc=0; pqc-inventory merge /out/fleet /out/scan -o /out/fleet-again >/dev/null 2>&1 || mrc=$?
[ "$mrc" -eq 2 ] || { echo "FAIL: merging a merged fleet CBOM exited $mrc, expected 2"; exit 1; }
echo "merge checks passed"

step "ssh runner: scan this container over loopback SSH as root and as unprivileged user (0016)"
sh /src/tests/distro/ssh-loopback.sh
SSHCFG=/tmp/e2e-ssh/ssh_config
SSHSCAN="-m keys,configs --key-paths /srv/e2e,/etc/e2e-tls --no-probe"
before=$(ls -d /tmp/pqcinv.* 2>/dev/null | wc -l)
src=0
# shellcheck disable=SC2086
pqc-inventory ssh -F "$SSHCFG" --python "$PY" -o /out/ssh -j 2 --merge --lang en \
  root@e2e-root pqcscan@e2e-user -- $SSHSCAN || src=$?
[ "$src" -eq 1 ] || { echo "FAIL: ssh runner exited $src, expected 1 (all hosts collected, P1 key)"; exit 1; }
after=$(ls -d /tmp/pqcinv.* 2>/dev/null | wc -l)
[ "$after" -eq "$before" ] || { echo "FAIL: ssh runner left a temporary directory on the target"; ls -d /tmp/pqcinv.*; exit 1; }
"$PY" - <<'PYEOF' || exit 1
import json, os
run = json.load(open("/out/ssh/ssh-run.json"))
st = {h["label"]: h["status"] for h in run["hosts"]}
assert st == {"e2e-root": "p1", "e2e-user": "p1"}, run["hosts"]
for lb in ("e2e-root", "e2e-user"):
    for n in ("cbom.cdx.json", "report.md", "summary.json", "commands.log"):
        assert os.path.isfile(os.path.join("/out/ssh", lb, n)), (lb, n)
user = open("/out/ssh/e2e-user/report.md", encoding="utf-8").read()
assert "Not started as root" in user, "unprivileged ssh scan lacks the non-root note"
assert "Not started as root" not in open("/out/ssh/e2e-root/report.md", encoding="utf-8").read()
fl = json.load(open("/out/ssh/_fleet/summary.json"))["fleet"]
assert fl["hosts"] == 2 and fl["by_priority"]["P1"] >= 1, fl
print("ssh runner ok: %d hosts collected and merged" % fl["hosts"])
PYEOF
# second run: both hosts are skipped (resume), the unreachable one fails -> exit 3, results kept
src=0
# shellcheck disable=SC2086
pqc-inventory ssh -F "$SSHCFG" --python "$PY" -o /out/ssh --merge \
  root@e2e-root pqcscan@e2e-user root@e2e-down -- $SSHSCAN >/out/ssh-resume.txt 2>&1 || src=$?
[ "$src" -eq 3 ] || { echo "FAIL: resume run with an unreachable host exited $src, expected 3"; cat /out/ssh-resume.txt; exit 1; }
"$PY" - <<'PYEOF' || exit 1
import json
st = {h["label"]: h["status"] for h in json.load(open("/out/ssh/ssh-run.json"))["hosts"]}
assert st == {"e2e-root": "skipped", "e2e-user": "skipped", "e2e-down": "failed"}, st
print("ssh runner resume ok")
PYEOF
printf 'e2e-root\n-oProxyCommand=touch /tmp/e2e-pwned\n' > /tmp/e2e-ssh/hosts
src=0; pqc-inventory ssh -F "$SSHCFG" -o /out/ssh-bad --hosts /tmp/e2e-ssh/hosts 2>/dev/null || src=$?
[ ! -e /tmp/e2e-pwned ] && [ ! -e /out/ssh-bad ] || { echo "FAIL: injected ssh option was executed"; exit 1; }
[ "$src" -eq 2 ] || { echo "FAIL: option injection as destination exited $src, expected 2"; exit 1; }
kill "$(cat /tmp/e2e-ssh/sshd.pid)" 2>/dev/null || true
echo "ssh runner checks passed"
