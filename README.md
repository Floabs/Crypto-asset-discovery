# pqc-inventory

[![ci](https://github.com/Floabs/Crypto-asset-discovery/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Floabs/Crypto-asset-discovery/actions/workflows/ci.yml)

Deterministisches Open-Source-Werkzeug (Python-Standardbibliothek + POSIX-sh, **keine KI zur Laufzeit**), das auf
Linux-Hosts ein strukturiertes **Krypto-Inventar** erstellt,
jede Fundstelle hinsichtlich **Quantensicherheit** einstuft und das Ergebnis als **CycloneDX-1.6-CBOM** sowie als
lesbaren **Markdown-Report mit Migrationsprioritäten** ausgibt.

Motivation: Für die Post-Quanten-Migration (NSA CNSA 2.0, EU-PQC-Fahrplan, BSI TR-02102) ist ein Krypto-Inventar
der erste Pflichtschritt. Der Scan ist **read-only** und eignet sich damit auch für Produktivsysteme.

## Schnellstart

```bash
git clone https://github.com/Floabs/Crypto-asset-discovery.git && cd Crypto-asset-discovery
sudo ./install.sh --run            # Abhängigkeiten installieren und sofort scannen
# oder getrennt:
sudo ./install.sh
sudo pqc-inventory -o /root/cbom-$(hostname)
```

`install.sh --run` legt die Ausgabe im aktuellen Verzeichnis als `pqc-inventory-<host>-<datum>/` ab (Eigentümer
root). Spätere Scans überspringen frühere Ausgaben von pqc-inventory, auch wenn sie unter `/home` oder `/root` liegen,
und nennen sie im Report.

Minimale Systeme und Container haben oft weder `git` noch `sudo`: als root `apt-get install git` (bzw. `dnf`,
`zypper`, `pacman -S`, `apk add`) oder ohne git das Archiv holen und `sudo` weglassen:

```bash
curl -fsSL https://github.com/Floabs/Crypto-asset-discovery/archive/refs/heads/main.tar.gz | tar -xz
cd Crypto-asset-discovery-main && ./install.sh --run      # als root
```

Ohne Installation (nur Python 3.8+): `sudo python3 -m pqcinv -o ausgabe/`. Was dabei an Werkzeugen fehlt (openssl,
ssh-keygen, gpg, readelf, ssh, ss, gnutls-cli), steht im Report unter *Methodik*; der Scan findet dann weniger.

`install.sh` holt syft und gitleaks über die GitHub-Releases (Prüfsumme wird verifiziert). Ist GitHub nicht
erreichbar, läuft der Scan mit den eingebauten Ersatzverfahren; Versionen festlegen mit
`SYFT_VERSION=… GITLEAKS_VERSION=… ./install.sh`, nur Distributionspakete mit `--no-external`.

**Aktualisieren:** im Klon `git pull && sudo ./install.sh`. **Deinstallieren:**
`sudo rm -rf /opt/pqc-inventory /usr/local/bin/pqc-inventory` (dazu `/usr/local/bin/syft` und
`/usr/local/bin/gitleaks`, falls `install.sh` sie installiert hat; die Distributionspakete bleiben).

## Unterstützte Distributionen

| Familie | Getestet in CI (Container) | Paketverwaltung / -datenbank |
|---|---|---|
| Debian | Debian 12, Ubuntu 24.04, Kali Rolling, Parrot | apt / dpkg |
| RHEL/Fedora | Fedora 41, Rocky Linux 9 (auch RHEL, AlmaLinux, CentOS Stream, Amazon Linux) | dnf, yum / rpm |
| SUSE | openSUSE Leap 15.6, Tumbleweed (auch SLES) | zypper / rpm |
| Arch | Arch Linux (auch Manjaro, EndeavourOS) | pacman |
| Alpine | Alpine 3.20 | apk |

`install.sh` erkennt die Paketverwaltung selbst. Die Familie wird aus `/etc/os-release` (`ID`, `ID_LIKE`)
bestimmt, die Paketzuordnung aus der tatsächlich vorhandenen Paketdatenbank.

## Tests

```bash
python3 -m pytest -q                      # Unit-Tests (ohne root, ohne Netz)
tests/distro/run.sh                       # alle Distributionen parallel in Docker-Containern
tests/distro/run.sh fedora-41 alpine-3.20 # Auswahl; JOBS=8 für mehr Parallelität
```

Jeder Distributionstest installiert mit `install.sh` in einem frischen Container, legt Wegwerf-Schlüssel an,
scannt als root und als unprivilegierter Benutzer, prüft 22 Erwartungen (`tests/distro/check_scan.py`) und
validiert die CBOM strikt gegen das CycloneDX-1.6-Schema (`pip install "cyclonedx-python-lib[json-validation]"`).
In GitHub Actions läuft jede Distribution als eigener paralleler Job.

## Was wird erfasst?

| Bereich | Inhalt | Methode / Werkzeuge |
|---|---|---|
| Bibliotheken | OpenSSL, GnuTLS, Libgcrypt, Nettle, NSS, libsodium, Mbed TLS, wolfSSL, Kerberos, liboqs, Botan …; Python-/Java-/JS-Kryptopakete; Kernel-Crypto-API | `ldconfig -p`, dpkg/rpm/pacman/apk, `openssl list`, `gnutls-cli --list`, `ssh -Q`, `gpg --version`, exportierte Symbole (`readelf --dyn-syms`), `/proc/crypto`, optional **syft**-SBOM |
| Binaries | Linkage jeder ELF-Datei an Krypto-Bibliotheken; **eigene/statisch eingebettete Krypto** | eigener ELF-Parser (DT_NEEDED); Byte-Signaturen (AES-S-Box/T-Tabellen, SHA-1/-256/-512, MD5, Keccak, ChaCha20, DES, Blowfish, Camellia, SM4, Ed25519-d, P-256-b, PKCS#1-DigestInfo, **ML-KEM-/ML-DSA-zetas**); eingebettete Versionsstrings (OpenSSL, BoringSSL, mbed TLS …); Go-Build-Info + `crypto/*`-Pakete |
| Schlüssel & Zertifikate | X.509 (PEM/DER), private/öffentliche Schlüssel, OpenSSH-Schlüssel, authorized_keys, known_hosts, CSR, DH-Parameter, PKCS#12, Java-Keystores, OpenPGP-Keyrings (inkl. GnuPG-Secret-Keys), Kerberos-Keytabs | `openssl x509/pkey/pkcs12`, `ssh-keygen -l`, eigener openssh-key-v1-Parser, `gpg --show-keys` (auf Kopie), `keytool`, `klist` |
| Zuordnung zu Programmen | welcher Dienst nutzt welchen Schlüssel/welches Zertifikat | Index aller Pfadverweise in `/etc` (nginx, Apache, Postfix, sshd, systemd-Units …), Paket (dpkg/rpm/pacman/apk), Pfadheuristik, Benutzer |
| Konfigurationen | sshd/ssh (effektiv via `sshd -T`/`ssh -G`), OpenSSL-Systemrichtlinie, nginx, Apache, Postfix (effektive Werte inkl. Standard), Dovecot, HAProxy, OpenVPN, WireGuard (inkl. PSK), strongSwan, LUKS, Passwort-Hashes (`/etc/shadow`, nur Zählung), Kerberos (krb5.conf, KDC, Keytab-enctypes), Samba, Kernel-Modulsignatur | `postconf`, `klist -k -e` (nie `-K`), `openssl ciphers` |
| Datenbanken | PostgreSQL (`postgresql.conf`, `pg_hba.conf`: TLS-Gruppen inkl. Versionsstandard, Cipher, Mindestversion, MD5/SCRAM/Klartext), MySQL/MariaDB (`my.cnf`: `tls_kex`, Cipher, TLS-Versionen, Authentisierungsplugin) | Dateien; Passwortzeilen werden vor dem Kopieren nach `raw/` entfernt |
| DNSSEC | BIND (`dnssec-policy`, öffentliche `K*.key`-Dateien – `.private` wird nie gelesen, Validierung/Vertrauensanker), Knot DNS, Unbound (Root-Vertrauensanker), systemd-resolved | Dateien |
| Kubernetes | kube-apiserver, etcd, kubelet, k3s/RKE2: TLS-Mindestversion und Cipher-Suites, Go-Standard-Schlüsselaustausch aus der Kubernetes-Version (≥ 1.33: X25519MLKEM768), `GODEBUG`-Abschaltung, etcd-Secret-Verschlüsselung (Provider und Schlüssellänge, nie der Schlüssel) | Static-Pod-Manifeste, `config.yaml`, `EncryptionConfiguration`, optional `kubelet --version` |
| Laufzeit | lauschende Dienste → **echter TLS-/SSH-Handshake gegen 127.0.0.1** (ausgehandelte Gruppe, Suite, Zertifikat, PQ-Hybrid-Test), bei Mail-, Verzeichnis- und Datenbankdiensten **per STARTTLS** (SMTP, IMAP, POP3, LDAP, PostgreSQL, MySQL/MariaDB; Dienste ohne STARTTLS und Klartext-Anmeldung vor TLS werden gemeldet); Prozesse mit geladenen Krypto-Bibliotheken, inkl. Prozesse mit **veralteter (gelöschter) Bibliotheksversion** | `ss -tlnp`, `openssl s_client` (Fallback: Python `ssl`), `ssh -vv`, `/proc/*/maps` |
| Secrets | API-Tokens, Passwörter in Konfigurationen, Zugangsdaten in URLs, WireGuard-Private-Keys | **gitleaks** (falls installiert), sonst eingebaute Regeln; Ausgabe immer **redigiert**; ein Fund je Datei und Regel mit Trefferzahl und Zeilen; Paket- und Build-Caches (Go-Modul-Cache, Cargo, Maven, node_modules …) werden ausgelassen und im Report genannt |

Private Schlüssel und Secrets werden **nie** ausgegeben: erfasst werden Typ, Größe, Fingerprint des öffentlichen
Teils, Pfad, Rechte, Eigentümer, Paket und nutzendes Programm.

## Einstufung

| Status | Bedeutung | Beispiele |
|---|---|---|
| ⛔ klassisch gebrochen | schon heute unsicher | MD5, SHA-1-Signaturen, RC4, DES/3DES, DSA, RSA < 2048, DH < 2048 |
| 🔴 quantum-unsicher | durch Shor-Algorithmus gebrochen | RSA, DH, ECDH/X25519, ECDSA, Ed25519 |
| 🟠 veraltet | nicht akut gebrochen | HMAC-SHA1, Blowfish, ECB-Modus |
| 🟢 PQ-Hybrid | klassisch + PQC | X25519MLKEM768, mlkem768x25519-sha256, sntrup761x25519-sha512 |
| 🟢 quantum-resistent | | AES, ChaCha20, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS |

Zusätzlich wird je Verfahren der **NIST-PQC-Sicherheitslevel** und die **CNSA-2.0-Konformität** (AES-256, SHA-384+,
ML-KEM-1024, ML-DSA-87, LMS/XMSS) ausgewiesen.

### Mathematische Basis und Gitter-Hinweis (Stand Dezember 2026)

Jedes Verfahren trägt seine **mathematische Basis** (`pqc:math_basis` in der CBOM, Spalte *Basis* im Report,
`pq_basis` in der CSV): 🔶 gitterbasiert strukturiert (ML-KEM, ML-DSA, FN-DSA, NTRU, Hybride damit),
🔷 gitterbasiert unstrukturiert (FrodoKEM), 🔷 hashbasiert (SLH-DSA, LMS, XMSS), 🔷 codebasiert (HQC, Classic McEliece).
Anlass ist ein Ende November 2026 veröffentlichter theoretischer Quantenangriff auf Modul-Gitter: ML-KEM/ML-DSA bleiben
als quantum-resistent eingestuft und empfohlen, bekommen aber einen Hinweis (`pqc:advisory`); reine Gitterverfahren
unter der höchsten Stufe landen in P4, langlebige nur gitterbasiert signierte Zertifikate ebenfalls. Hashbasierte
Signaturen werden für Vertrauensanker und Firmware hervorgehoben. Einordnung und Quellen:
[docs/pqc-vertrauenslage.md](docs/pqc-vertrauenslage.md).

### Migrationsprioritäten

| Priorität | Kriterien |
|---|---|
| P1 kritisch | gebrochenes Verfahren in Nutzung (nicht: abgelaufene Zertifikate ohne zugeordneten Dienst, diese P3); privater Schlüssel weltlesbar; Schlüsselaustausch ohne PQC an erreichbarem Dienst (*Harvest now, decrypt later*) |
| P2 hoch | Schlüsselaustausch ohne PQC in Konfiguration; quantum-unsichere Dienst-Schlüssel; Zertifikate mit Gültigkeit über 2030; Binaries mit eingebetteter Public-Key-Krypto; weltlesbare Klartext-Secrets |
| P3 mittel | PQ-Hybrid-KEX, aber klassische Authentisierung; Benutzer-Schlüssel; Zertifikate < 2030; mögliche Secrets (Treffer der generischen gitleaks-Regel außerhalb von Konfigurationsdateien) |
| P4 niedrig | Vertrauensanker/Keyrings und mit Anwendungen gelieferte CA-Bündel (Migration durch CA/Distribution), generische Secret-Treffer in SBOM/CBOM-Dateien, Test-/Beispielmaterial aus Paketen, nur CNSA-2.0-Lücken (AES-128, SHA-256), reine Gitter-PQC unter höchster Stufe (ML-KEM-512/768, ML-DSA-44/65), langlebige nur gitterbasiert signierte Zertifikate |

## Ausgabe

```
<ausgabe>/
├── cbom.cdx.json     CycloneDX 1.6 CBOM (validiert gegen das offizielle Schema)
├── report.md         Report: Zusammenfassung, Prioritäten, Verfahren, Bibliotheken, Binaries,
│                     Protokolle, Zertifikate, Schlüssel, Secrets, Methodik
├── report.html       derselbe Report als eine HTML-Datei, plus filter- und sortierbare Tabelle aller
│                     Fundstellen (lädt nichts nach, funktioniert offline, druckbar)
├── findings.sarif    SARIF 2.1.0 für Code-Scanning-/Schwachstellen-Dashboards (P1-P4 als Ergebnisse)
├── findings.csv      alle Fundstellen (Excel, ;-getrennt), sortiert nach Priorität
├── summary.json      Kennzahlen (für Dashboards / Vergleich mehrerer Hosts)
├── commands.log      jeder ausgeführte Befehl (Nachvollziehbarkeit / Audit)
├── raw/              Rohausgaben aller Werkzeuge
└── .pqc-inventory-output   Markierung: spätere Scans überspringen dieses Verzeichnis
```

Exit-Code `2`, wenn P1-Funde vorliegen (für CI/Ansible/Cron), `3`, wenn ein `--image`-Archiv nicht scanbar ist (beschädigt, manipuliert, mehrdeutig, zu groß), sonst `0`.

CBOM-Struktur: Verfahren als `cryptographic-asset` (`assetType: algorithm`, mit `primitive`,
`nistQuantumSecurityLevel` …), Zertifikate (`certificate`, mit `signatureAlgorithmRef`/`subjectPublicKeyRef`),
Schlüssel (`related-crypto-material`), Protokolle (`protocol`, mit `cipherSuites`), Bibliotheken (`library` mit
`purl`), Binaries (`application`). `dependencies` verknüpft Bibliotheken (`provides`) und Fundstellen (`dependsOn`)
mit den Verfahren; Fundorte stehen in `evidence.occurrences`, Einstufung in `properties` (`pqc:*`).
Menschenlesbare Texte stehen dort auf Deutsch und zusätzlich auf Englisch mit der Endung `_en`
(`pqc:recommendation_en`, `pqc:priority_en`, `pqc:priority_reason_en`, `pqc:flags_en`, `pqc:status_en`,
`pqc:advisory_en`, `pqc:purpose_en`, `pqc:role_en`, `pqc:protection_en`, `pqc:name_en` für vom Scanner gebildete
Namen), unabhängig von `--lang`. Werkzeuge nehmen `pqc:X_en` und fallen auf `pqc:X` zurück.

SARIF: ein Ergebnis je Fundstelle mit Priorität P1-P4 (Level `error` für P1/P2, `warning` für P3, `note` für
P4), eine Regel je Prioritätsbegründung mit stabiler ID (`pqc/world-readable-private-key`,
`pqc/classical-kex-exposed` …) und `security-severity`, Pfade relativ zu `HOSTROOT` (= `file:///` des gescannten
Hosts), stabile `partialFingerprints`. Secrets erscheinen nur mit Datei und Zeile, ohne Ausschnitt oder Hinweis.
Jede Regel mit passender Schwachstellenklasse verweist auf die CWE (MITRE CWE 4.21): `run.taxonomies` mit den
verwendeten CWE-Einträgen, `relationships` je Regel und das Tag `external/cwe/cwe-N`, das GitHub Code Scanning
anzeigt (z. B. `pqc/world-readable-private-key` → CWE-732, quantum-unsichere Verfahren → CWE-327,
Klartextdienste → CWE-319, Secrets im Klartext → CWE-312, CNSA-2.0-/Lattice-Stufenlücken → CWE-326).
Texte folgen `--lang`, IDs, CWE-Namen und Fingerprints nicht. Hochladen in GitHub Code Scanning, z. B. aus einem Workflow:

```yaml
- uses: github/codeql-action/upload-sarif@v4   # aktuelle Hauptversion, am besten per Commit-SHA gepinnt
  with:
    sarif_file: pqc-inventory-out/findings.sarif
    category: pqc-inventory-<host>
```

oder per `gh api repos/OWNER/REPO/code-scanning/sarifs -f commit_sha=… -f ref=refs/heads/main -f sarif="$(gzip -c
findings.sarif | base64 -w0)"`. Andere Werkzeuge (DefectDojo, SonarQube, VS Code SARIF Viewer) lesen die Datei direkt.
Grenzen von GitHub Code Scanning: höchstens 25.000 Ergebnisse je Lauf (die Konsole warnt darüber) und 10 MB
gzip-komprimiert; GitHub zeigt nur Ergebnisse mit Datei an, Fundstellen ohne Datei (Live-Handshakes, System-Policy)
stehen als `logicalLocations` in der Datei und vollständig in `report.html`. GitHub berechnet eigene Fingerprints aus
dem Dateiinhalt; `pqcInventoryFinding/v1` dient anderen Werkzeugen und `pqc-inventory diff`-artigen Vergleichen.

## Scans vergleichen

```bash
pqc-inventory diff ALT NEU                 # Markdown-Vergleich auf stdout
pqc-inventory diff ALT NEU -o vergleich/   # schreibt vergleich/diff.md und vergleich/diff.json
pqc-inventory diff ALT NEU --json          # sprachneutrales JSON auf stdout
pqc-inventory diff ALT NEU --lang en       # Bericht auf Englisch
```

`ALT` und `NEU` sind Scan-Ausgabeverzeichnisse oder `cbom.cdx.json`-Dateien. Fundstellen werden über ihre stabile
`bom-ref` zugeordnet; ein erneuertes Zertifikat oder ein getauschter Schlüssel am selben Ort gilt als *ersetzt*,
wenn die Zuordnung eindeutig ist. Jede Fundstelle wird eingeordnet als **auf PQC migriert**, verbessert,
**verschlechtert**, sonst geändert, neu oder entfallen; dazu neue/entfallene/umgestufte Verfahren und
Bibliotheksänderungen (Version, PQC-Fähigkeit).

**Regression** = eine Fundstelle, deren Priorität (bei Gleichstand: Status) schlechter wurde, oder eine neue
Fundstelle mit P1/P2. Exit-Code `0` = keine Regression, `1` = Regression (z. B. als CI-Gate), `2` = Aufruf- oder
Eingabefehler. Unterschiedliche Hosts, Rechte (root/kein root), Werkzeugversionen oder vertauschte Reihenfolge
werden als Einschränkung im Bericht genannt. Mehr Treffer in einem P1/P2-Secret-Fund gelten ebenfalls als
Verschlechterung. Scans vor 0.2.0 führen jede Secret-Zeile einzeln; `diff` fasst sie je Datei und Regel zusammen
(nicht bei Flotten-CBOMs aus `merge`).

## Mehrere Hosts zusammenführen

```bash
pqc-inventory merge scans/                       # alle Unterverzeichnisse mit cbom.cdx.json (z. B. scans/web01, scans/db01)
pqc-inventory merge web01/ db01/ app.cdx.json -o flotte/ --name produktion --lang en
```

Führt fertige Scans vieler Hosts offline zu einer Flotte zusammen; gescannt wird dabei nichts (die Scans selbst
laufen wie gewohnt auf jedem Host oder per `pqc-inventory ssh`, siehe unten). Ein `SCAN` ist ein
Scan-Ausgabeverzeichnis, eine `cbom.cdx.json` von pqc-inventory oder ein Verzeichnis, dessen direkte
Unterverzeichnisse Scans sind. Ergebnis in `-o DIR` (Standard `./pqc-inventory-fleet-<datum>`):

- `cbom.cdx.json`: eine CycloneDX-1.6-CBOM der Flotte. Jeder Host ist eine `operating-system`-Komponente
  (`host:<name>`), die per `dependencies` auf alles zeigt, was auf ihm gefunden wurde. Gleiche Komponenten (gleiche
  `bom-ref`, gleicher Inhalt) erscheinen einmal mit `pqc:hosts`/`pqc:host_count`; Fundorte lauten `host:/pfad`.
  Gleiche `bom-ref` mit anderem Inhalt (andere Einstellungen, andere Version, andere Priorität) bleibt je Variante
  getrennt (`<bom-ref>@<host>`).
- `report.md`: Hosts, **Prioritäten der Flotte** (nach Priorität, dann nach Zahl der betroffenen Hosts: eine
  Maßnahme an einem gemeinsamen Zertifikat oder einer gemeinsamen sshd-Einstellung wirkt auf alle diese Hosts),
  Verfahren und Bibliotheken über alle Hosts.
- `summary.json`: sprachneutrale Kennzahlen je Host und für die Flotte.

Gleiche Eingabe doppelt, mehrere Scans mit demselben Hostnamen (`name#2`), unterschiedliche Werkzeugversionen,
Scans mit/ohne root und auf verschiedenen Hosts unterschiedlich eingestufte Verfahren (es gilt die schlechteste
Einstufung) werden als Einschränkung genannt. Verfahren werden getrennt nach *in Verwendung* (mit den Hosts, auf denen
sie genutzt werden) und *nur von Bibliotheken angeboten* aufgeführt. Die Reihenfolge der Argumente ändert nichts an der Ausgabe.
Exit-Code `0` = keine P1-Fundstelle in der Flotte, `1` = mindestens eine, `2` = Aufruf- oder Eingabefehler (z. B.
keine CBOM von pqc-inventory, bereits zusammengeführte Flotten-CBOM, Ausgabeverzeichnis = Eingabe).

## Mehrere Hosts per SSH scannen

```bash
pqc-inventory ssh web01 admin@db01 -o scans/ --merge                 # scans/web01, scans/db01, scans/_fleet
pqc-inventory ssh --hosts hosts.txt -j 8 --sudo -o scans/ -- --fast  # Optionen nach -- gehen an jeden Scan
pqc-inventory ssh v6=ssh://root@[fe80::1]:2222 -o scans/            # NAME=ZIEL legt den Verzeichnisnamen fest
```

Führt den unveränderten, read-only Scan per SSH auf jedem Host aus und legt jede Ausgabe als `DIR/<host>/` ab,
also genau das Layout, das `pqc-inventory merge DIR` liest; `--merge` erledigt das am Ende nach `DIR/_fleet/`.

- **SSH des Bedieners:** es läuft der OpenSSH-Client mit deiner `~/.ssh/config`, deinem Agent und deinen
  `known_hosts` (`-F` für eine andere Konfiguration, Sprunghosts per `ProxyJump`), immer mit `BatchMode=yes`: keine
  Passwortabfrage, keine gespeicherten Zugangsdaten. `--sudo` startet den Scan mit `sudo -n` (ohne Passwort).
- **Nichts wird auf dem Ziel installiert:** pqc-inventory geht als Zip-Anwendung über die SSH-Verbindung, läuft in
  einem privaten `mktemp -d`-Verzeichnis (Modus 0700) und das Verzeichnis wird beim Beenden gelöscht, auch wenn der
  Scan scheitert oder die Verbindung abbricht. Das Ziel braucht Python >= 3.8 (`--python`), `sh`, `mktemp` und
  `tar`; welche optionalen Werkzeuge (openssl, gpg, ...) dort fehlen, steht wie gewohnt im Report des Hosts.
  Nur ein hart beendeter Zielprozess (SIGKILL, Stromausfall) kann `/tmp/pqcinv.XXXXXX` zurücklassen.
- **Rückgabe ist nicht vertrauenswürdig:** angenommen werden nur reguläre Dateien und Verzeichnisse mit relativen
  Namen, höchstens `--max-output-mb` (Standard 512) und 10 000 Dateien je Host, mit `cbom.cdx.json`; erst dann wird
  das Ergebnis nach `DIR/<host>/` verschoben.
- **Teilausfälle:** ein Host, der nicht erreichbar ist oder scheitert, hält die anderen nicht auf. `DIR/ssh-run.json`
  nennt je Host Ziel, Status (`ok`, `p1`, `skipped`, `failed`), Exit-Code, Dauer, Fehler und die ssh-Kommandozeile.
  Ein erneuter Lauf mit demselben `-o` überspringt Hosts mit vorhandenem Ergebnis (`--rescan` scannt sie neu).
- `-j N` Hosts parallel (Standard 4), `--timeout S` je Host (Standard 3600), `--lang de|en`, Ctrl-C beendet alle
  Verbindungen und verwirft Teilergebnisse.

Exit-Code `0` = alle Hosts gesammelt, keine P1-Fundstelle; `1` = alle gesammelt, P1 auf mindestens einem Host (bzw.
in der Flotte mit `--merge`); `2` = Aufruffehler (z. B. ein Ziel, das mit `-` beginnt, `-o` nach `--`); `3` = mindestens
ein Host fehlgeschlagen.

## Optionen

```
pqc-inventory [-o DIR] [-m libs,binaries,keys,configs,runtime,secrets,sbom] [--skip MODULE,...]
              [--key-paths P,..] [--bin-paths P,..] [--secret-paths P,..] [--full] [--fast]
              [--no-probe] [--max-file-mb N] [--syft-timeout MIN] [--secrets-tool auto|gitleaks|builtin] [--lang de|en|auto]
              [--root DIR | --image PATH [--image-ref REF] [--platform OS/ARCH] [--image-max-gb N]]
```

- `--full`: Schlüssel und Secrets im ganzen Dateisystem suchen (Standard: /etc, /home, /root, /opt, /srv, /var/lib, /var/www, /usr/local, CA-Stores)
- `--fast`: Binary-Scan nur Linkage, ohne Konstanten-Suche (spart Zeit auf großen Systemen)
- `--no-probe`: keine Handshakes gegen lokale Dienste
- `--lang en`: Report (`report.md`, `report.html`), SARIF-Texte, CSV-Werte, Konsole und `--help` auf Englisch (Standard: `de`, unabhängig von `LANG`).
  `cbom.cdx.json` und `summary.json` sind sprachneutral und für beide Sprachen identisch, Scans bleiben also
  vergleichbar. English: `pqc-inventory --lang en --help`.
- `--lang auto`: Sprache aus der Umgebung wie bei gettext (`LC_ALL`, `LC_MESSAGES`, `LANG`, davor die Liste in
  `LANGUAGE`); deutsche Locales ergeben `de`, alles andere (auch `C`/`POSIX` oder nichts gesetzt) `en`. Gilt auch für
  `diff` und `merge`. Die CBOM hängt davon nicht ab.

- `--root DIR`: entpacktes Container-Image oder Root-Dateisystem offline scannen, ohne es zu starten (siehe unten).
- `--image PATH`: Image-Archiv (`docker save`, `podman save`) oder OCI-Layout direkt scannen (siehe unten).

## Container-Images und Root-Dateisysteme scannen (`--root`)

```sh
# Docker/Podman: Dateisystem eines Images entpacken (das Image wird dabei nicht gestartet)
c=$(docker create registry.example.com/app:1.4)
mkdir rootfs && docker export "$c" | tar -x -C rootfs --exclude='dev/*' && docker rm "$c"
pqc-inventory --root ./rootfs -o scan-app-1.4

# Podman ohne Export:            pqc-inventory --root "$(podman image mount app:1.4)"
# OCI-Layout (skopeo + umoci):   umoci unpack --rootless --image app:1.4 bundle && pqc-inventory --root bundle/rootfs
# VM-/Appliance-Image:           read-only mounten und das Mount-Verzeichnis angeben
```

- Pfade im Report und in der CBOM sind Pfade **im Image** (`/etc/ssh/sshd_config`), Betriebssystem, Paketdatenbank,
  Architektur, Hostname und Dateieigentümer stammen aus dem Image (`/etc/os-release`, dpkg/rpm/pacman/apk,
  ELF-Header von `/bin/sh`, `/etc/hostname`, `/etc/passwd`). Die CBOM trägt `pqcinv:scan-target=rootfs`.
- **Nichts aus dem Image wird ausgeführt.** Konfigurationen kommen aus den Dateien (`sshd_config` samt `Include`,
  nginx/Apache/Dovecot/HAProxy, `main.cf`, Datenbanken, DNSSEC, Kubernetes); Standardwerte, die nur der laufende Dienst
  kennt, werden mit einem Hinweis als nicht aufgelöst markiert. Laufzeitprüfung (Prozesse, Ports, Handshakes) entfällt.
- Das Image gilt als **nicht vertrauenswürdig**: Symlinks werden innerhalb des Images aufgelöst (ein absoluter Link
  auf `/etc/shadow` zeigt auf das `/etc/shadow` *des Images*), `..` verlässt das Image nie, Symlink-Schleifen brechen
  ab, und es werden nur reguläre Dateien geöffnet (keine FIFOs oder Gerätedateien).
- Images mit rpm-Datenbank brauchen `rpm` auf dem scannenden Host für die Paketzuordnung (sonst Hinweis).
- Als root scannen, wenn das Image root-only-Dateien enthält und als root entpackt wurde (mit `--image` nicht nötig).

## Image-Archive und OCI-Layouts scannen (`--image`)

Ohne Container-Runtime und ohne vorheriges Entpacken: `pqc-inventory` liest das Archiv, prüft alle Digests,
wendet die Layer samt Whiteouts in ein privates Temp-Verzeichnis an, scannt es wie `--root` und löscht es danach.

```sh
docker save registry.example.com/app:1.4 -o app.tar     # oder: podman save ... -o app.tar
pqc-inventory --image app.tar -o scan-app-1.4

skopeo copy docker://registry.example.com/app:1.4 oci:app-layout     # OCI-Layout-Verzeichnis
pqc-inventory --image app-layout --platform linux/arm64             # Multi-Plattform: Plattform wählen
pqc-inventory --image both.tar --image-ref db:16                    # Archiv mit mehreren Images
```

- Eingaben: OCI-Layout (Verzeichnis oder tar, auch gzip), Docker-Archiv (`manifest.json`, alt und ab Docker 25),
  Podman (`docker-archive`, `oci-archive`, `oci-dir`). Layer: unkomprimiert, gzip, bzip2, xz; zstd mit Python ≥ 3.14
  oder installiertem `zstd`. Kein Registry-Zugriff (offline): Images vorher mit `docker save`/`skopeo copy` holen.
- Enthält das Archiv mehrere Images oder Plattformen, bricht der Scan mit Exit-Code 3 ab und listet sie; mit
  `--image-ref` (Tag, z. B. `app:1.4`, oder Digest-Präfix `sha256:…` wie in `docker images`) und `--platform` wählen.
- Das Archiv gilt als **nicht vertrauenswürdig**: Namen mit `..` bleiben im Image, Symlinks als Elternverzeichnis
  werden innerhalb des Images aufgelöst, Hardlinks nur auf Dateien im Image, Gerätedateien und FIFOs werden nie
  angelegt, setuid-Bits nie auf die Platte geschrieben. Ein falscher Digest stoppt den Scan.
- Eigentümer, Rechte und Zeitstempel kommen aus dem Archiv, auch **ohne root**: Auf der Platte gehören alle Dateien
  dem scannenden Benutzer (0600/0700), die Werte des Images führt der Scanner separat.
- Platzbedarf: die entpackte Größe des Images in `$TMPDIR` (z. B. `TMPDIR=/var/tmp pqc-inventory --image …`);
  Grenze `--image-max-gb` (Standard 16). Die CBOM trägt `pqcinv:scan-target=image`, `pqcinv:image-ref`,
  `pqcinv:image-digest` und `pqcinv:image-platform`.

## Grenzen

- Konstanten-Funde in Binaries sind **Indizien**: Sie belegen eine Implementierung, nicht deren Nutzung.
- Passwortgeschützte Keystores/Schlüssel werden nur mit Metadaten erfasst (OpenSSH-Schlüssel ausgenommen: deren öffentlicher Teil ist unverschlüsselt).
- Ohne root fehlen u. a. `/etc/shadow`, fremde Home-Verzeichnisse, `sshd -T` und fremde Prozesse.
- Kein Netzwerk-Scan anderer Hosts, keine Quellcode-Analyse (dafür: sonar-cryptography, CodeQL, cdxgen).

## Abgrenzung

IBM Quantum Safe Explorer/Remediator, Keyfactor AgileSec und SandboxAQ AQtive Guard sind kommerziell;
cdxgen und sonar-cryptography analysieren primär Quellcode/Repos. pqc-inventory zielt auf den **laufenden
Linux-Host** (installierte Bibliotheken, Binaries, Schlüsselmaterial, Dienstkonfigurationen, Live-Handshakes)
sowie entpackte Container-Images (`--root`) und ist vollständig offline, read-only und deterministisch.

## Lizenz

MIT, siehe [LICENSE](LICENSE).
