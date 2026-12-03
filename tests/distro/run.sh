#!/usr/bin/env bash
# Distribution E2E tests: one fresh container per distribution, run in parallel.
# Each container runs install.sh, scans itself (root + unprivileged), checks the results,
# and the host validates every CBOM against the CycloneDX 1.6 schema and every SARIF file against SARIF 2.1.0.
#
#   tests/distro/run.sh                    # all distributions from distros.tsv
#   tests/distro/run.sh fedora-41 arch     # a selection
#   JOBS=3 tests/distro/run.sh             # parallelism (default: 4)
#   PQC_E2E_EXTERNAL=1 tests/distro/run.sh # also install syft/gitleaks from GitHub releases
#   PQC_E2E_SCAN_ARGS="--fast" ...         # extra pqc-inventory arguments
#   E2E_DOCKER_ARGS="--network host ..."   # extra docker run arguments (proxy, mirrors, CA mounts)
#   E2E_PRE="sed -i ... /etc/apt/..."      # shell commands run in the container before install.sh
#   DOCKER=podman tests/distro/run.sh      # use podman
#
# Results: tests/distro/out/<name>/{log.txt,scan/,scan-user/}; exit 1 if any distribution failed.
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

one() {  # name image family pkgdb purl
  local name=$1 image=$2 dir="$OUT/$1" t0=$SECONDS rc
  rm -rf "$dir"; mkdir -p "$dir"
  # shellcheck disable=SC2086
  "$DOCKER" run --rm --name "pqcinv-e2e-$name-$$" \
      -v "$REPO:/src:ro" -v "$dir:/out" \
      -e PQC_E2E_EXTERNAL="${PQC_E2E_EXTERNAL:-0}" -e PQC_E2E_SCAN_ARGS="${PQC_E2E_SCAN_ARGS:-}" -e E2E_PRE="${E2E_PRE:-}" \
      ${E2E_DOCKER_ARGS:-} "$image" sh /src/tests/distro/in-container.sh "$3" "$4" "$5" > "$dir/log.txt" 2>&1
  rc=$?
  if [[ $rc -eq 0 && -f "$dir/scan/cbom.cdx.json" ]]; then
    python3 "$HERE/validate_cbom.py" "$dir/scan/cbom.cdx.json" >> "$dir/log.txt" 2>&1 || rc=1
    python3 "$HERE/validate_sarif.py" "$dir"/scan*/findings.sarif >> "$dir/log.txt" 2>&1 || rc=1
  fi
  echo "$rc $((SECONDS - t0))" > "$dir/result"
  printf '%-22s %s (%ss)\n' "$name" "$([[ $rc -eq 0 ]] && echo PASS || echo FAIL)" "$((SECONDS - t0))"
}
export -f one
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
