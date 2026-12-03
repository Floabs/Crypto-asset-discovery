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
