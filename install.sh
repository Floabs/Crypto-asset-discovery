#!/bin/sh
# pqc-inventory installer for Linux (POSIX sh: works on Debian/Ubuntu/Kali/Parrot, Fedora/RHEL/Rocky/Alma,
# openSUSE/SLES, Arch/Manjaro and Alpine).
#
#   sudo ./install.sh                 # prerequisites + tool
#   sudo ./install.sh --run           # ... and start a full scan right away
#   sudo ./install.sh --no-external   # distribution packages only, no syft/gitleaks download
#   sudo ./install.sh --with-java     # also a JRE (keytool for Java keystores)
#   sudo ./install.sh --run -- --fast # everything after -- is passed to pqc-inventory
#
# syft and gitleaks come from their official GitHub releases and are verified against the
# project's published SHA-256 checksum file. Pin versions with SYFT_VERSION / GITLEAKS_VERSION.
set -eu

PREFIX=${PREFIX:-/opt/pqc-inventory}
BIN=${BIN:-/usr/local/bin}
RUN=0; EXTERNAL=1; JAVA=0
while [ $# -gt 0 ]; do
  case "$1" in
    --run) RUN=1 ;;
    --no-external) EXTERNAL=0 ;;
    --with-java) JAVA=1 ;;
    --) shift; break ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 1 ;;
  esac
  shift
done

[ "$(id -u)" -eq 0 ] || { echo "please run as root (sudo)" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
log() { printf '[install] %s\n' "$*"; }

# ------------------------------------------------------------ package manager + package names
if command -v apt-get >/dev/null 2>&1; then
  PM=apt
  PKGS="python3 openssl openssh-client binutils gnupg iproute2 gnutls-bin cryptsetup-bin util-linux procps curl ca-certificates tar"
  JAVA_PKG=default-jre-headless
elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
  PM=dnf; command -v dnf >/dev/null 2>&1 || PM=yum
  PKGS="python3 openssl openssh-clients binutils gnupg2 iproute gnutls-utils cryptsetup util-linux procps-ng ca-certificates tar"
  command -v curl >/dev/null 2>&1 || PKGS="$PKGS curl"   # curl-minimal conflicts with curl on Fedora/RHEL
  JAVA_PKG=java-latest-openjdk-headless
elif command -v zypper >/dev/null 2>&1; then
  PM=zypper
  PKGS="python3 openssl openssh-clients binutils gpg2 iproute2 gnutls cryptsetup util-linux procps curl ca-certificates tar gzip"
  JAVA_PKG=java-21-openjdk-headless
elif command -v pacman >/dev/null 2>&1; then
  PM=pacman
  PKGS="python openssl openssh binutils gnupg iproute2 gnutls cryptsetup util-linux procps-ng curl ca-certificates tar gzip"
  JAVA_PKG=jre-openjdk-headless
elif command -v apk >/dev/null 2>&1; then
  PM=apk
  PKGS="python3 openssl openssh-client binutils gnupg iproute2 gnutls-utils cryptsetup util-linux procps curl ca-certificates tar"
  JAVA_PKG=openjdk21-jre-headless
else
  echo "no supported package manager found (apt, dnf, yum, zypper, pacman, apk)" >&2; exit 1
fi
[ "$JAVA" -eq 1 ] && PKGS="$PKGS $JAVA_PKG"
log "package manager: $PM"
log "installing: $PKGS"
pm_install() {
  case "$PM" in
    apt) apt-get update -qq && apt-get install -y -qq --no-install-recommends $PKGS >/dev/null ;;
    dnf|yum) $PM install -y -q $PKGS >/dev/null ;;
    zypper) zypper --non-interactive --quiet install --no-recommends $PKGS >/dev/null ;;
    pacman) pacman -Sy --noconfirm --needed --quiet $PKGS >/dev/null ;;
    apk) apk add --no-cache --quiet $PKGS >/dev/null ;;
  esac
}
export DEBIAN_FRONTEND=noninteractive
# a mirror that is unreachable or being updated usually works again (or is another one) shortly after
try=1
until pm_install; do
  [ "$try" -lt 3 ] || { echo "package installation failed after $try attempts" >&2; exit 1; }
  log "package installation failed, retrying in $((try * 20)) s"
  sleep $((try * 20)); try=$((try + 1))
done

# ------------------------------------------------------------ pick a Python >= 3.8
PY=""
for c in python3.14 python3.13 python3.12 python3.11 python3.10 python3.9 python3.8 python3; do
  p=$(command -v "$c" 2>/dev/null) || continue
  if "$p" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' 2>/dev/null; then PY=$p; break; fi
done
if [ -z "$PY" ] && [ "$PM" = zypper ]; then
  log "system python3 is older than 3.8, installing python311"
  zypper --non-interactive --quiet install --no-recommends python311 >/dev/null && PY=$(command -v python3.11)
fi
[ -n "$PY" ] || { echo "Python >= 3.8 required" >&2; exit 1; }
log "python: $PY ($("$PY" -c 'import platform; print(platform.python_version())'))"

# ------------------------------------------------------------ optional external tools
arch_syft() { case "$(uname -m)" in x86_64) echo amd64;; aarch64|arm64) echo arm64;; armv7l) echo armv7;; *) echo "";; esac; }
arch_gitleaks() { case "$(uname -m)" in x86_64) echo x64;; aarch64|arm64) echo arm64;; armv7l) echo armv7;; *) echo "";; esac; }
latest() {  # repo -> newest release version; the API allows 60 unauthenticated calls per hour and address,
  # so on 403/429 (shared NAT, CI runners) fall back to the redirect of github.com/<repo>/releases/latest
  v=$(curl -fsSL "https://api.github.com/repos/$1/releases/latest" 2>/dev/null |
      sed -n 's/.*"tag_name": *"v\{0,1\}\([^"]*\)".*/\1/p' | head -1)
  [ -n "$v" ] || v=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$1/releases/latest" 2>/dev/null |
                     sed -n 's#.*/releases/tag/v\{0,1\}\([^/]*\)$#\1#p')
  printf '%s' "$v"
}
fetch_verified() {  # repo version asset checksums-file
  base="https://github.com/$1/releases/download/v$2"
  curl -fsSL -o "$TMPD/$3" "$base/$3" && curl -fsSL -o "$TMPD/$4" "$base/$4" || return 1
  want=$(awk -v f="$3" '{n=$2; sub(/^\*/, "", n)} n == f {print $1}' "$TMPD/$4")
  have=$(sha256sum "$TMPD/$3" | awk '{print $1}')
  [ -n "$want" ] && [ "$want" = "$have" ] || { echo "checksum mismatch for $3" >&2; return 1; }
  tar -xzf "$TMPD/$3" -C "$TMPD"
}
install_release() {  # name repo arch-fn
  command -v "$1" >/dev/null 2>&1 && return 0
  a=$($3); v=$(eval "printf '%s' \"\${$(echo "$1" | tr a-z A-Z)_VERSION:-}\"")
  [ -n "$v" ] || v=$(latest "$2" || true)
  if [ -z "$a" ]; then log "$1: no release for architecture $(uname -m), skipped (scan uses its fallback)"; return 0; fi
  if [ -z "$v" ]; then
    log "$1: newest version not found (GitHub not reachable?), skipped (scan uses its fallback);"
    log "  pin a version to retry: $(echo "$1" | tr a-z A-Z)_VERSION=x.y.z ./install.sh"
    return 0
  fi
  log "installing $1 $v"
  if fetch_verified "$2" "$v" "${1}_${v}_linux_${a}.tar.gz" "${1}_${v}_checksums.txt"; then
    install -m 0755 "$TMPD/$1" "$BIN/$1"
  else
    log "$1 installation failed, scan will use its fallback"
  fi
}
if [ "$EXTERNAL" -eq 1 ]; then
  TMPD=$(mktemp -d); trap 'rm -rf "$TMPD"' EXIT
  install_release syft anchore/syft arch_syft
  install_release gitleaks gitleaks/gitleaks arch_gitleaks
fi

# ------------------------------------------------------------ the tool itself
log "installing pqc-inventory to $PREFIX"
mkdir -p "$PREFIX" "$BIN"
rm -rf "$PREFIX/pqcinv"
cp -r "$HERE/pqcinv" "$PREFIX/"
find "$PREFIX" -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true
cat > "$BIN/pqc-inventory" <<EOF
#!/bin/sh
exec "$PY" -I -c 'import sys; sys.path.insert(0, "$PREFIX"); from pqcinv.cli import main; sys.exit(main())' "\$@"
EOF
chmod 0755 "$BIN/pqc-inventory"
for t in syft gitleaks gnutls-cli keytool ss; do
  if command -v "$t" >/dev/null 2>&1; then log "  available: $t"; else log "  not available: $t (fallback used)"; fi
done
log "done. run: sudo pqc-inventory -o /root/cbom-\$(hostname)"

if [ "$RUN" -eq 1 ]; then
  OUT=${PQC_OUT:-$PWD/pqc-inventory-$(hostname 2>/dev/null || cat /etc/hostname)-$(date +%Y%m%d-%H%M%S)}
  log "starting scan -> $OUT"
  rc=0; "$BIN/pqc-inventory" -o "$OUT" "$@" || rc=$?
  [ "$rc" -eq 0 ] || [ "$rc" -eq 2 ] || exit "$rc"
fi
