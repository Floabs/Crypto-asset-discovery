#!/usr/bin/env bash
# Distribution E2E tests: one fresh container per distribution, run in parallel.
# Each container runs install.sh, scans itself (root + unprivileged), checks the results,
# and the host validates every CBOM against the CycloneDX 1.6 schema and every
# SARIF file against SARIF 2.1.0. Afterwards the container's
# file system is exported and scanned offline from the host with --root (change 0008), with
# symlinks that point at a bait file on the host; the same checks run on that image scan.
# Finally the container is committed, written with `docker save` and that archive is scanned with
# --image (change 0013): layers unpacked into a private temp dir that must be gone afterwards.
#
#   tests/distro/run.sh                    # all distributions from distros.tsv
#   tests/distro/run.sh fedora-41 arch     # a selection
#   JOBS=3 tests/distro/run.sh             # parallelism (default: 4)
#   PQC_E2E_EXTERNAL=1 tests/distro/run.sh # also install syft/gitleaks from GitHub releases
#   PQC_E2E_SCAN_ARGS="--fast" ...         # extra pqc-inventory arguments
#   E2E_DOCKER_ARGS="--network host ..."   # extra docker run arguments (proxy, mirrors, CA mounts)
#   E2E_PRE="sed -i ... /etc/apt/..."      # shell commands run in the container before install.sh
#   DOCKER=podman tests/distro/run.sh      # use podman
#   PQC_E2E_IMAGE=0 tests/distro/run.sh    # skip the exported-image (--root) and image-archive (--image) scans
#
# Results: tests/distro/out/<name>/{log.txt,scan/,scan-user/,image/scan/,archive/scan/}; exit 1 if any
# distribution failed.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
OUT="$HERE/out"
DOCKER=${DOCKER:-docker}
JOBS=${JOBS:-4}

mapfile -t ROWS < <(grep -v '^\s*#' "$HERE/distros.tsv" | grep -v '^\s*$')
if [[ $# -gt 0 ]]; then
  SEL=()
  for want in "$@"; do
    hit=$(printf '%s\n' "${ROWS[@]}" | awk -v n="$want" '$1 == n')
    [[ -n "$hit" ]] || { echo "unknown distribution: $want (see distros.tsv)" >&2; exit 2; }
    SEL+=("$hit")
  done
  ROWS=("${SEL[@]}")
fi

image_scan() {  # name container family pkgdb purl -- export the container, scan it offline with --root
  local dir="$OUT/$1" root="$OUT/$1/rootfs" rc up
  rm -rf "$root" "$dir/image"; mkdir -p "$root" "$dir/image"
  echo "== image scan: $DOCKER export | tar -x; pqc-inventory --root (0008)"
  "$DOCKER" export "$2" | tar -x -C "$root" --exclude='dev/*' 2>/dev/null
  if [[ ! -e "$root/etc/os-release" && ! -e "$root/usr/lib/os-release" ]]; then
    echo "FAIL image export: no os-release in $root"; chmod -R u+rwX "$root" 2>/dev/null; rm -rf "$root"; return 1
  fi
  # bait on the scanning host, reachable only by escaping the image through symlinks
  printf 'PQC-E2E-HOST-BAIT-0008\n' > "$dir/host-bait.txt"
  up=$(printf '../%.0s' $(seq 1 30))
  mkdir -p "$root/srv/e2e"
  ln -sfn "$dir/host-bait.txt" "$root/etc/e2e-host-bait.pem"
  ln -sfn "$up${dir#/}/host-bait.txt" "$root/srv/e2e/relative-bait.env"
  ln -sfn "$dir" "$root/srv/e2e/host-dir"
  (cd "$REPO" && python3 -m pqcinv --root "$root" -o "$dir/image/scan" ${PQC_E2E_SCAN_ARGS:-})
  rc=$?
  if [[ $rc -eq 0 || $rc -eq 2 ]]; then
    python3 "$HERE/check_scan.py" "$dir/image" "$3" "$4" "$5" --image "$dir/host-bait.txt" &&
      python3 "$HERE/validate_cbom.py" "$dir/image/scan/cbom.cdx.json" &&
      python3 "$HERE/validate_sarif.py" "$dir/image/scan/findings.sarif" &&
      # 0010: host scan + image scan merged into one fleet CBOM on the runner
      { (cd "$REPO" && python3 -m pqcinv merge "$dir/scan" "$dir/image/scan" -o "$dir/image/fleet" --lang en) || [[ $? -eq 1 ]]; } &&
      python3 "$HERE/validate_cbom.py" "$dir/image/fleet/cbom.cdx.json"
    rc=$?
  else
    echo "FAIL pqc-inventory --root exited with $rc"
  fi
  chmod -R u+rwX "$root" 2>/dev/null; rm -rf "$root"
  return $rc
}

archive_scan() {  # name container family pkgdb purl -- commit + save the container, scan the archive with --image
  local dir="$OUT/$1" tag="pqcinv-e2e-$1:$$" rc tmpd="$OUT/$1/archive-tmp"
  rm -rf "$dir/archive" "$tmpd" "$dir/archive.tar"; mkdir -p "$dir/archive" "$tmpd"
  echo "== image archive scan: $DOCKER commit + $DOCKER save; pqc-inventory --image (0013)"
  # bait on the scanning host, reachable only through symlinks that are part of the committed image
  printf 'PQC-E2E-HOST-BAIT-0013\n' > "$dir/archive-bait.txt"
  mkdir -p "$dir/archive-links"
  ln -sfn "$dir/archive-bait.txt" "$dir/archive-links/host-bait.pem"
  # (docker cp refuses relative links that climb out of the container; unit tests cover those)
  ln -sfn "$dir" "$dir/archive-links/host-dir"
  if ! "$DOCKER" cp "$dir/archive-links" "$2:/srv/e2e-archive" || ! "$DOCKER" commit "$2" "$tag" > /dev/null ||
      ! "$DOCKER" save -o "$dir/archive.tar" "$tag"; then
    echo "FAIL $DOCKER commit/save"; "$DOCKER" rmi "$tag" > /dev/null 2>&1; return 1
  fi
  "$DOCKER" rmi "$tag" > /dev/null 2>&1
  # shellcheck disable=SC2086
  (cd "$REPO" && TMPDIR="$tmpd" python3 -m pqcinv --image "$dir/archive.tar" -o "$dir/archive/scan" ${PQC_E2E_SCAN_ARGS:-})
  rc=$?
  if [[ $rc -eq 0 || $rc -eq 2 ]]; then
    python3 "$HERE/check_scan.py" "$dir/archive" "$3" "$4" "$5" --image "$dir/archive-bait.txt" image &&
      python3 "$HERE/validate_cbom.py" "$dir/archive/scan/cbom.cdx.json" &&
      python3 "$HERE/validate_sarif.py" "$dir/archive/scan/findings.sarif"
    rc=$?
    if [[ -n "$(ls -A "$tmpd")" ]]; then
      echo "FAIL temporary directories left behind: $(ls -A "$tmpd")"; rc=1
    else
      echo "ok    no temporary unpack directory left"
    fi
  else
    echo "FAIL pqc-inventory --image exited with $rc"
  fi
  rm -rf "$tmpd" "$dir/archive.tar" "$dir/archive-links"
  return $rc
}

one() {  # name image family pkgdb purl
  local name=$1 image=$2 dir="$OUT/$1" t0=$SECONDS rc cname="pqcinv-e2e-$1-$$"
  rm -rf "$dir"; mkdir -p "$dir"
  # shellcheck disable=SC2086
  "$DOCKER" run --name "$cname" \
      -v "$REPO:/src:ro" -v "$dir:/out" \
      -e PQC_E2E_EXTERNAL="${PQC_E2E_EXTERNAL:-0}" -e PQC_E2E_SCAN_ARGS="${PQC_E2E_SCAN_ARGS:-}" -e E2E_PRE="${E2E_PRE:-}" \
      ${E2E_DOCKER_ARGS:-} "$image" sh /src/tests/distro/in-container.sh "$3" "$4" "$5" > "$dir/log.txt" 2>&1
  rc=$?
  if [[ $rc -eq 0 && -f "$dir/scan/cbom.cdx.json" ]]; then
    python3 "$HERE/validate_cbom.py" "$dir/scan/cbom.cdx.json" "$dir/fleet/cbom.cdx.json" \
      "$dir"/ssh/e2e-*/cbom.cdx.json "$dir/ssh/_fleet/cbom.cdx.json" >> "$dir/log.txt" 2>&1 || rc=1
    python3 "$HERE/validate_sarif.py" "$dir"/scan*/findings.sarif >> "$dir/log.txt" 2>&1 || rc=1
  fi
  if [[ $rc -eq 0 && "${PQC_E2E_IMAGE:-1}" != 0 ]]; then
    image_scan "$name" "$cname" "$3" "$4" "$5" >> "$dir/log.txt" 2>&1 || rc=1
    archive_scan "$name" "$cname" "$3" "$4" "$5" >> "$dir/log.txt" 2>&1 || rc=1
  fi
  "$DOCKER" rm -f "$cname" > /dev/null 2>&1
  echo "$rc $((SECONDS - t0))" > "$dir/result"
  printf '%-22s %s (%ss)\n' "$name" "$([[ $rc -eq 0 ]] && echo PASS || echo FAIL)" "$((SECONDS - t0))"
}
export -f one image_scan archive_scan
export HERE REPO OUT DOCKER

mkdir -p "$OUT"
echo "running ${#ROWS[@]} distribution(s), $JOBS in parallel; logs in $OUT/<name>/log.txt"
printf '%s\n' "${ROWS[@]}" | xargs -P "$JOBS" -L 1 bash -c 'one "$@"' _

fail=0
for r in "${ROWS[@]}"; do
  name=$(awk '{print $1}' <<<"$r")
  read -r rc _ < "$OUT/$name/result" 2>/dev/null || rc=1
  if [[ -n "${GITHUB_ACTIONS:-}" ]]; then      # full log in CI, collapsed
    echo "::group::$name log"; cat "$OUT/$name/log.txt"; echo "::endgroup::"
  fi
  if [[ "$rc" != 0 ]]; then
    fail=1
    echo "---- $name: last lines of log"
    tail -n 25 "$OUT/$name/log.txt"
  fi
done
exit $fail
