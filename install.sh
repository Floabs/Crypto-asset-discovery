#!/usr/bin/env bash
# pqc-inventory - Installer fuer Debian-basierte Systeme (Debian, Ubuntu, Parrot OS, Kali, Mint ...)
#
#   sudo ./install.sh                 # Abhaengigkeiten + Tool installieren
#   sudo ./install.sh --run           # ... und danach sofort einen vollstaendigen Scan starten
#   sudo ./install.sh --no-external   # nur Debian-Pakete, kein syft/gitleaks von GitHub
#   sudo ./install.sh --with-java     # zusaetzlich JRE (keytool fuer Java-Keystores)
#
# Externe Werkzeuge werden von den offiziellen GitHub-Releases geladen und per SHA-256
# gegen die vom Projekt veroeffentlichte Checksummen-Datei geprueft. Versionen sind ueber
# SYFT_VERSION / GITLEAKS_VERSION festlegbar (Standard: neueste Version).
set -euo pipefail

PREFIX=/opt/pqc-inventory
BIN=/usr/local/bin
RUN=0; EXTERNAL=1; JAVA=0; RUN_ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --run) RUN=1 ;;
    --no-external) EXTERNAL=0 ;;
    --with-java) JAVA=1 ;;
    --) shift; RUN_ARGS=("$@"); break ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "Unbekannte Option: $1" >&2; exit 1 ;;
  esac
  shift
done

[[ $EUID -eq 0 ]] || { echo "Bitte mit sudo/root ausfuehren." >&2; exit 1; }
command -v apt-get >/dev/null || { echo "Nur Debian-basierte Systeme (apt) werden unterstuetzt." >&2; exit 1; }
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
log() { printf '\033[1;34m[install]\033[0m %s\n' "$*"; }

# ------------------------------------------------------------------ Debian-Pakete
PKGS=(python3 openssl openssh-client binutils gnupg iproute2 gnutls-bin cryptsetup-bin
      util-linux procps curl ca-certificates tar)
apt-cache show mokutil >/dev/null 2>&1 && PKGS+=(mokutil)
[[ $JAVA -eq 1 ]] && PKGS+=(default-jre-headless)
log "Installiere Debian-Pakete: ${PKGS[*]}"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends "${PKGS[@]}" >/dev/null

# ------------------------------------------------------- externe Werkzeuge (GitHub)
arch_syft() { case "$(uname -m)" in x86_64) echo amd64;; aarch64) echo arm64;; armv7l) echo armv7;; *) echo "";; esac; }
arch_gitleaks() { case "$(uname -m)" in x86_64) echo x64;; aarch64) echo arm64;; armv7l) echo armv7;; *) echo "";; esac; }

latest() {  # $1 = owner/repo -> Versionsnummer ohne "v"
  curl -fsSL "https://api.github.com/repos/$1/releases/latest" | sed -n 's/.*"tag_name": *"v\{0,1\}\([^"]*\)".*/\1/p' | head -1
}

fetch_verified() {  # $1 repo, $2 version, $3 asset, $4 checksums-asset -> entpackt nach $TMPD
  local base="https://github.com/$1/releases/download/v$2"
  curl -fsSL -o "$TMPD/$3" "$base/$3"
  curl -fsSL -o "$TMPD/$4" "$base/$4"
  (cd "$TMPD" && grep " $3\$" "$4" | sha256sum -c --quiet -) || { echo "Checksumme fuer $3 falsch!" >&2; return 1; }
  tar -xzf "$TMPD/$3" -C "$TMPD"
}

if [[ $EXTERNAL -eq 1 ]]; then
  TMPD="$(mktemp -d)"; trap 'rm -rf "$TMPD"' EXIT
  if ! command -v syft >/dev/null; then
    a=$(arch_syft); v="${SYFT_VERSION:-$(latest anchore/syft || true)}"
    if [[ -n "$a" && -n "$v" ]]; then
      log "Installiere syft $v (SBOM aller Paket-Oekosysteme)"
      fetch_verified anchore/syft "$v" "syft_${v}_linux_${a}.tar.gz" "syft_${v}_checksums.txt" \
        && install -m 0755 "$TMPD/syft" "$BIN/syft" || log "syft-Installation fehlgeschlagen - wird uebersprungen"
    else log "syft: Architektur/Version nicht ermittelbar - uebersprungen"; fi
  fi
  if ! command -v gitleaks >/dev/null; then
    a=$(arch_gitleaks); v="${GITLEAKS_VERSION:-$(latest gitleaks/gitleaks || true)}"
    if [[ -n "$a" && -n "$v" ]]; then
      log "Installiere gitleaks $v (Secret-Scanner)"
      fetch_verified gitleaks/gitleaks "$v" "gitleaks_${v}_linux_${a}.tar.gz" "gitleaks_${v}_checksums.txt" \
        && install -m 0755 "$TMPD/gitleaks" "$BIN/gitleaks" || log "gitleaks-Installation fehlgeschlagen - wird uebersprungen"
    else log "gitleaks: Architektur/Version nicht ermittelbar - uebersprungen"; fi
  fi
fi

# ------------------------------------------------------------------ Tool selbst
log "Installiere pqc-inventory nach $PREFIX"
mkdir -p "$PREFIX"
rm -rf "$PREFIX/pqcinv"
cp -r "$HERE/pqcinv" "$PREFIX/"
cat > "$BIN/pqc-inventory" <<EOF
#!/bin/sh
PYTHONPATH="$PREFIX" exec python3 -I -c 'import sys; sys.path.insert(0, "$PREFIX"); from pqcinv.cli import main; sys.exit(main())' "\$@"
EOF
chmod 0755 "$BIN/pqc-inventory"
log "Fertig. Aufruf: sudo pqc-inventory -o /root/cbom-\$(hostname)"
for t in syft gitleaks gnutls-cli keytool; do
  command -v "$t" >/dev/null && log "  verfuegbar: $t" || log "  nicht verfuegbar: $t (Scan laeuft trotzdem, mit Fallback)"
done

if [[ $RUN -eq 1 ]]; then
  OUT="${PQC_OUT:-$PWD/pqc-inventory-$(hostname)-$(date +%Y%m%d-%H%M%S)}"
  log "Starte Scan -> $OUT"
  "$BIN/pqc-inventory" -o "$OUT" "${RUN_ARGS[@]}" || [[ $? -eq 2 ]]
fi
