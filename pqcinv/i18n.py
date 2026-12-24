"""Text layer for human-readable output (report.md, findings.csv values, console, --help).

Model (gettext style, stdlib only): the source language is German. Every user-facing German text in the code is a
message id; a catalogue maps it to its translation. Scanners and the classifier keep producing German text and
``Translator.text`` translates it when the report is rendered, so machine-readable output (CBOM, summary.json) stays
language-neutral and the scanners need no change to gain a language.

Lookup order in ``Translator.text``:
  1. exact message id
  2. templates: message ids with ``%s``/``%d`` placeholders; captured values are translated recursively when they
     are message ids themselves, otherwise passed through unchanged (paths, names, tool output)
  3. compound texts joined with "; ", " / " or ", " are translated piece by piece
Anything that still does not match is returned unchanged (German): a missing entry never breaks a scan.
tests/unit/test_i18n.py fails when a German text that can reach the report has no entry.
"""
import os
import re

LANGS = ("de", "en")
DEFAULT_LANG = "de"
AUTO = "auto"
LANG_CHOICES = LANGS + (AUTO,)      # what --lang accepts; AUTO is resolved by resolve_lang() before any output
AUTO_FALLBACK = "en"
SEPARATORS = ("; ", " / ", ", ")
# templates whose captured value is itself a message id (all other captured values are host data)
ARG_IDS = frozenset([
    "gitleaks meldete einen Fehler, Ergebnis fuer %s moeglicherweise unvollstaendig (%s)",
    "gitleaks lieferte kein Ergebnis fuer %s (%s)", "syft meldete einen Fehler, SBOM moeglicherweise unvollstaendig (%s)",
    "syft lieferte keine SBOM (%s) - Krypto-Pakete aus pip/npm/Maven/Go nur per Dateisystem-Heuristik erfasst",
    "Image entpacken: %d %s nicht angelegt", "OpenPGP-%s", "requirepass: %s; ACL-Benutzer: %d; aclfile: %s", "TLS deaktiviert (ssl = no), Dienst lauscht auf %s: E-Mails und Anmeldungen unverschluesselt", "TLS deaktiviert (tls-port 0), Dienst lauscht auf %s: Daten und Passwoerter unverschluesselt", "TLS deaktiviert, mongod lauscht auf %s: Daten und Anmeldungen unverschluesselt", "security.authorization nicht aktiviert und mongod lauscht auf %s: Zugriff ohne Anmeldung", "Methode %s (%s): Klartextpasswort, nur durch %s geschuetzt", "Schluessel: %s; Zonen: %s", "smtpd bietet kein TLS an (smtpd_tls_security_level=%s, kein Zertifikat)", "Plugin je Benutzer in der Datenbank pruefen (mysql.user / mysql.global_priv)%s", "Algorithmen: %s; Signierung: %s", "Validierung %s; Vertrauensanker: %s", "dnssec-validation %s; Vertrauensanker: %s", "DNSSEC=%s", "enctypes nicht ermittelt (%s)", "enctypes: %s", "password_encryption=%s; pg_hba: %s", "Schreib-Provider identity: %s unverschluesselt in etcd gespeichert", "Kubernetes-Version unbekannt: Go-Standard-Schluesselaustausch nicht ableitbar%s",
])

# Texts that are identical in every language (product, standard and algorithm names). Listed so that the coverage
# test can tell "checked, nothing to translate" from "forgotten".
NEUTRAL = frozenset([
    "", "%d s", "%s %s", "%s (%s)", "%s / %s", "%s TLS", "%s, PBKDF %s, Version %s", "%s: %s", "***", "-",
    "; allow_weak_crypto=true!", "allow_weak_crypto=true!", "?", "`%s` (CycloneDX 1.6)", "AES-256 (CNSA 2.0)", "AES-256 (CNSA 2.0)-GCM",
    "Apache httpd", "apk", "APT", "APT/gpgv", "AWS Access Key", "AWS-LC", "Botan", "CBOM", "certbot -> Webserver",
    "Crypto++", "DKMS/Kernel", "dm-crypt", "Docker", "Docker-TLS", "Dovecot", "Dovecot TLS (%s)", "Exim", "Exim SMTP-TLS (%s)", "OpenLDAP", "OpenLDAP slapd TLS (%s)", "MongoDB", "MongoDB TLS (%s)", "Authenticators: %s", "password-hash: %s; rootpw: %s", "auth_allow_cleartext = yes", "disable_plaintext_auth = no",
    "enctypes: %s%s", "GitHub Token", "GitLab Token", "gitleaks", "GnuTLS", "Google API Key", "gpg", "GPGME",
    "HMAC-SHA2-256/512", "Host", "IPsec-Material", "IPsec/IKE %s", "Java-Truststore", "jitterentropy (RNG)",
    "JSON Web Token", "JVM", "Kerberos", "Kerberos (krb5.conf)", "SCRAM-SHA-256", "TLS", "Kerberos KDC", "Knot DNS", "BIND", "Unbound", "PostgreSQL", "etcd", "systemd-resolved", "on", "off", " %s", " (%s)", "%s TLS (%s)", "etcd TLS (%s)", "Kernel", "kubelet", "Kubernetes", "Kubernetes-PKI",
    "libargon2", "libb2 (BLAKE2)", "libcryptsetup", "Libgcrypt", "libkcapi (Kernel Crypto API)", "libmcrypt",
    "liboqs (Open Quantum Safe)", "libsecp256k1", "libsodium", "libssh", "libssh2", "LibTomCrypt", "libvirt",
    "libvirt-TLS", "Linux-Kernel", "LUKS %s", "Mbed TLS", "MIT Kerberos (k5crypto)", "Mozilla NSS", "Nettle",
    "nginx", "ntlm auth=%s, server min protocol=%s", "OK", "OpenAI/Anthropic API Key",
    "OpenPGP %s %s", "OpenSSH", "OpenSSH-Client (ssh)", "OpenSSH-Server (sshd)", "OpenSSL", "OpenSSL libcrypto",
    "OpenSSL libssl", "OpenVPN", "OpenVPN %s", "P1", "p11-kit (PKCS#11)", "pacman", "pacman-key", "PAM/login",
    "PKI-Material", "Postfix", "Postfix SMTP-TLS", "pqc-inventory %s", "Python requests", "REDACTED (gitleaks)",
    "root", "RPM (dnf)", "RPM (dnf/yum/zypper)", "RPM (zypper)", "Samba", "Samba (smb.conf)",
    "scrypt/bcrypt", "Slack Token", "ssh", "SSH-Public-Key", "sshd", "Status", "Stripe Secret Key", "strongSwan",
    "TLS-Material", "tor", "TPM2 TSS", "VPN-Material", "WireGuard", "WireGuard %s", "WireGuard PrivateKey", "wolfSSL",
    "yescrypt/Argon2id", "zypper",
    # constant signatures of the binary scan (technical names)
    "AES (S-Box)", "AES (inverse S-Box)", "Camellia (Sigma)", "ChaCha20/Salsa20 (sigma)", "DES (S-Box 1)",
    "ML-DSA/Dilithium (zetas)", "ML-KEM/Kyber (zetas)", "RSA PKCS#1 v1.5 (DigestInfo SHA-256)", "SHA-1 (IV)",
    "SHA-256 (K)", "SHA-512 (K)", "SM4 (S-Box)",
    "sshd -T", "ssh -G",
])

EN = {
    # ------------------------------------------------------------------ classifier: status, basis, priority labels
    "klassisch gebrochen": "classically broken",
    "quantum-unsicher": "quantum-vulnerable",
    "veraltet": "legacy",
    "PQ-Hybrid (quantum-resistent)": "PQ hybrid (quantum-resistant)",
    "quantum-resistent": "quantum-resistant",
    "unbekannt": "unknown",
    "gitterbasiert (Modul-Gitter)": "lattice-based (module lattice)",
    "gitterbasiert (NTRU-Gitter)": "lattice-based (NTRU lattice)",
    "gitterbasiert (unstrukturiert)": "lattice-based (unstructured)",
    "hashbasiert": "hash-based",
    "codebasiert": "code-based",
    "klassisch (Faktorisierung/dlog)": "classical (factoring/dlog)",
    "symmetrisch/Hash": "symmetric/hash",
    "P1 kritisch": "P1 critical",
    "P2 hoch": "P2 high",
    "P3 mittel": "P3 medium",
    "P4 niedrig": "P4 low",

    # ------------------------------------------------------------------ classifier: advisories
    "Gitterbasiert (Modul-LWE/SIS): seit 2026-11 existiert ein theoretischer quasi-polynomieller Quantenangriff; "
    "fuer genormte Parameter derzeit weit von praktisch. Hoechste Stufe (ML-KEM-1024/ML-DSA-87), Hybride mit anderer "
    "mathematischer Basis und Krypto-Agilitaet einplanen":
        "Lattice-based (module LWE/SIS): since 2026-11 a theoretical quasi-polynomial quantum attack exists; for the "
        "standardised parameters it is currently far from practical. Plan for the highest level "
        "(ML-KEM-1024/ML-DSA-87), hybrids with a different mathematical basis and crypto-agility",
    "Gitterbasiert (NTRU): strukturiertes Gitter, Einfluss der Modul-Gitter-Ergebnisse von 2026-11 noch ungeklaert - "
    "beobachten, Krypto-Agilitaet einplanen":
        "Lattice-based (NTRU): structured lattice, impact of the 2026-11 module-lattice results still unclear - "
        "monitor, plan for crypto-agility",
    "Hybrid klassisch + Gitter: schuetzt gegen klassische Gitter-Fortschritte, gegen Quanten-angreifer traegt nur der "
    "Gitteranteil; Krypto-Agilitaet einplanen":
        "Hybrid classical + lattice: protects against classical lattice advances, against quantum attackers only the "
        "lattice part holds; plan for crypto-agility",
    "Hashbasiert: Sicherheit beruht nur auf der Hashfunktion, von den Gitter-Ergebnissen 2026-11 nicht betroffen - "
    "bevorzugt fuer langlebige Signaturen, Firmware und Vertrauensanker":
        "Hash-based: security rests only on the hash function, not affected by the 2026-11 lattice results - "
        "preferred for long-lived signatures, firmware and trust anchors",
    "Codebasiert: von den Gitter-Ergebnissen 2026-11 nicht betroffen - Alternative zu ML-KEM":
        "Code-based: not affected by the 2026-11 lattice results - alternative to ML-KEM",
    "Unstrukturiertes Gitter (LWE): von den Modul-Gitter-Ergebnissen 2026-11 nicht betroffen":
        "Unstructured lattice (LWE): not affected by the 2026-11 module-lattice results",

    # ------------------------------------------------------------------ classifier: recommendations
    "ML-KEM (FIPS 203), moeglichst ML-KEM-1024, Uebergang hybrid: X25519MLKEM768 (TLS, OpenSSL >= 3.5) bzw. "
    "mlkem768x25519-sha256 (OpenSSH >= 9.9), krypto-agil umsetzen":
        "ML-KEM (FIPS 203), preferably ML-KEM-1024, hybrid transition: X25519MLKEM768 (TLS, OpenSSL >= 3.5) or "
        "mlkem768x25519-sha256 (OpenSSH >= 9.9), implement crypto-agile",
    "ML-DSA (FIPS 204), moeglichst ML-DSA-87, langlebige Signaturen/Vertrauensanker: SLH-DSA (FIPS 205), "
    "Code-/Firmware-Signatur: LMS/XMSS (SP 800-208)":
        "ML-DSA (FIPS 204), preferably ML-DSA-87, long-lived signatures/trust anchors: SLH-DSA (FIPS 205), "
        "code/firmware signing: LMS/XMSS (SP 800-208)",
    "SHA-384/SHA-512 oder SHA3-384/512 (CNSA 2.0)": "SHA-384/SHA-512 or SHA3-384/512 (CNSA 2.0)",
    "Sofort ersetzen - bereits klassisch unsicher": "Replace immediately - already classically insecure",
    "Sofort ersetzen - bereits klassisch unsicher (Kollisionen praktisch)":
        "Replace immediately - already classically insecure (practical collisions)",
    "PQC-Standard FIPS 203": "PQC standard FIPS 203",
    "PQC-Standard FIPS 204": "PQC standard FIPS 204",
    "hoechste Stufe ML-KEM-1024 bevorzugen": "prefer the highest level ML-KEM-1024",
    "hoechste Stufe ML-DSA-87 bevorzugen": "prefer the highest level ML-DSA-87",
    "Parametersatz pruefen (ML-KEM-1024)": "check the parameter set (ML-KEM-1024)",
    "Parametersatz pruefen (ML-DSA-87)": "check the parameter set (ML-DSA-87)",
    "PQC-Standard FIPS 205 (hashbasiert, nicht Teil von CNSA 2.0)":
        "PQC standard FIPS 205 (hash-based, not part of CNSA 2.0)",
    "Zustandsbehaftete hashbasierte Signatur (SP 800-208, CNSA 2.0 fuer Firmware/Software)":
        "Stateful hash-based signature (SP 800-208, CNSA 2.0 for firmware/software)",
    "PQC (FIPS 206, Entwurf; nicht Teil von CNSA 2.0)": "PQC (FIPS 206, draft; not part of CNSA 2.0)",
    "PQC-KEM auf unstrukturiertem Gitter (nicht NIST-standardisiert)":
        "PQC KEM on an unstructured lattice (not NIST-standardised)",
    "PQC-KEM (nicht NIST-standardisiert)": "PQC KEM (not NIST-standardised)",
    "PQC-KEM (nicht NIST-standardisiert); ML-KEM-1024 bzw. Hybrid":
        "PQC KEM (not NIST-standardised); ML-KEM-1024 or hybrid",
    "Codebasierter PQC-KEM (HQC: 2025 von NIST als zweiter KEM ausgewaehlt, Norm in Arbeit; nicht Teil von CNSA 2.0)":
        "Code-based PQC KEM (HQC: selected by NIST in 2025 as second KEM, standard in progress; "
        "not part of CNSA 2.0)",
    "Schluessellaenge pruefen": "check the key length",
    "AES-256 (CNSA 2.0) (Grover: effektiv 64 Bit)": "AES-256 (CNSA 2.0) (Grover: effectively 64 bits)",
    "UMAC-128 oder HMAC-SHA2-512": "UMAC-128 or HMAC-SHA2-512",
    "Gut - Hybrid-Verfahren": "Good - hybrid scheme",
    "langfristig ML-KEM-1024 (CNSA 2.0)": "long-term ML-KEM-1024 (CNSA 2.0)",
    "ECB-Modus vermeiden (keine Semantische Sicherheit)": "avoid ECB mode (no semantic security)",
    "64-Bit-Block/veraltet": "64-bit block/legacy",

    # ------------------------------------------------------------------ priority reasons (output.prioritize)
    "gitterbasierte PQC unter hoechster Stufe - Reserve wegen Gitter-Ergebnissen 2026-11: "
    "ML-KEM-1024/ML-DSA-87 bzw. Krypto-Agilitaet einplanen":
        "lattice-based PQC below the highest level - margin reduced by the 2026-11 lattice results: plan for "
        "ML-KEM-1024/ML-DSA-87 or crypto-agility",
    "langlebige Signatur nur gitterbasiert - fuer Vertrauensanker/Firmware hashbasierte Alternative (SLH-DSA, "
    "LMS/XMSS) bzw. Hybrid mit anderer Basis pruefen":
        "long-lived signature only lattice-based - for trust anchors/firmware consider a hash-based alternative "
        "(SLH-DSA, LMS/XMSS) or a hybrid with a different basis",
    "Test-/Beispielmaterial aus Softwarepaket (nicht produktiv, ggf. entfernen)":
        "test/sample material from a software package (not productive, remove if possible)",
    "Vertrauensanker/Keyring - Migration durch CA bzw. Distribution":
        "trust anchor/keyring - migration by the CA or distribution",
    "eigene/eingebettete Public-Key-Krypto - nur durch Hersteller/Neubau migrierbar":
        "own/embedded public-key crypto - migratable only by the vendor/a rebuild",
    "eigene/eingebettete Implementierung veralteter Verfahren (MD5/SHA-1/DES ...)":
        "own/embedded implementation of outdated algorithms (MD5/SHA-1/DES ...)",
    "eigene/eingebettete symmetrische Krypto/Hashes": "own/embedded symmetric crypto/hashes",
    "Secret in Test-/Beispieldatei": "secret in a test/sample file",
    "Secret im Klartext, weltlesbar": "plaintext secret, world-readable",
    "Secret im Klartext": "plaintext secret",
    "moegliches Secret (generische Regel ausserhalb einer Konfigurationsdatei) - pruefen":
        "possible secret (generic rule outside a configuration file) - check",
    "Treffer einer generischen Regel in SBOM/CBOM (Kennungen, Fingerprints)":
        "match of a generic rule in an SBOM/CBOM (identifiers, fingerprints)",
    "abgelaufenes Zertifikat mit gebrochenem Verfahren, keinem Dienst zugeordnet - entfernen":
        "expired certificate with a broken algorithm, not attributed to any service - remove",
    "privater Schluessel fuer alle Benutzer lesbar": "private key readable by all users",
    "klassisch gebrochenes Verfahren in Verwendung": "classically broken algorithm in use",
    "klassisch gebrochenes Verfahren aktiviert (nicht bevorzugt / Dienst nicht aktiv)":
        "classically broken algorithm enabled (not preferred / service not active)",
    "Schluesselaustausch ohne PQC an erreichbarem Dienst (Harvest-now-decrypt-later)":
        "key exchange without PQC on a reachable service (harvest-now-decrypt-later)",
    "Schluesselaustausch ohne PQC (Harvest-now-decrypt-later)": "key exchange without PQC (harvest-now-decrypt-later)",
    "Schluesselaustausch PQ-Hybrid, Authentisierung noch klassisch (RSA/ECC)":
        "key exchange PQ hybrid, authentication still classical (RSA/ECC)",
    "nicht CNSA-2.0-konform (AES-256/SHA-384 verlangt)": "not CNSA 2.0 compliant (AES-256/SHA-384 required)",
    "Vertrauensanker im CA-Store - Migration durch CA/Distribution":
        "trust anchor in the CA store - migration by the CA/distribution",
    "quantum-unsicheres Zertifikat mit Gueltigkeit ueber 2030": "quantum-vulnerable certificate valid beyond 2030",
    "quantum-unsicheres Zertifikat (bei Erneuerung migrieren)": "quantum-vulnerable certificate (migrate on renewal)",
    "quantum-unsicherer Schluessel eines Dienstes": "quantum-vulnerable key of a service",
    "quantum-unsicherer Benutzer-/sonstiger Schluessel": "quantum-vulnerable user/other key",
    "quantum-unsicherer oeffentlicher Schluessel": "quantum-vulnerable public key",
    "quantum-unsicheres Verfahren konfiguriert": "quantum-vulnerable algorithm configured",
    "veraltet bzw. nicht CNSA-2.0-konform": "legacy or not CNSA 2.0 compliant",
    "veraltetes Verfahren": "legacy algorithm",

    # ------------------------------------------------------------------ scanners: flags
    "kein PQ-/Hybrid-Schluesselaustausch angeboten (Harvest-now-decrypt-later)":
        "no PQ/hybrid key exchange offered (harvest-now-decrypt-later)",
    "PQ-Hybrid vorhanden, aber nicht bevorzugt": "PQ hybrid available but not preferred",
    "klassisch gebrochene Verfahren aktiviert: %s": "classically broken algorithms enabled: %s",
    "PresharedKey gesetzt: symmetrische PSK-Schicht schuetzt vor Harvest-now-decrypt-later":
        "PresharedKey set: symmetric PSK layer protects against harvest-now-decrypt-later",
    "akzeptiert X25519MLKEM768 (PQ-Hybrid), wenn vom Client angeboten":
        "accepts X25519MLKEM768 (PQ hybrid) when offered by the client",
    "PQ-Hybrid-Unterstuetzung nicht pruefbar (lokales OpenSSL < 3.5)":
        "PQ hybrid support not testable (local OpenSSL < 3.5)",
    "abgelaufen": "expired",
    "RSA < 2048 Bit": "RSA < 2048 bits",
    "gueltig ueber 2030 hinaus (CNSA-2.0-Frist)": "valid beyond 2030 (CNSA 2.0 deadline)",
    "privater Schluessel weltlesbar!": "private key world-readable!",
    "unverschluesselt gespeichert": "stored unencrypted",
    "geheimer Schluessel vorhanden": "secret key present",

    # ------------------------------------------------------------------ scanners: notes and console
    "HINWEIS: %s": "NOTE: %s",
    "   %s laeuft noch (%d min)": "   %s is still running (%d min)",
    "zuletzt fertig: %s": "last finished: %s",
    "liest das Dateisystem ein": "reading the file system",
    "syft: Netz- und Freigabe-Dateisysteme nicht durchsucht (%d): %s":
        "syft: network and shared file systems not searched (%d): %s",
    "Zeitlimit fuer syft in Minuten (Standard: 60, 0 = unbegrenzt)":
        "time limit for syft in minutes (default: 60, 0 = unlimited)",
    "   %s laeuft noch (%d min, Abbruch nach %d min)": "   %s is still running (%d min, stopped after %d min)",
    "Ausgabe nach %s": "Output to %s",
    "Abgebrochen in Modul %s": "Aborted in module %s",
    "Modul %s fehlgeschlagen: %s": "Module %s failed: %s",
    "Teilscan %s fehlgeschlagen: %s": "Partial scan %s failed: %s",
    "Keine bekannte Paketdatenbank gefunden (dpkg/rpm/pacman/apk) - Paketzuordnung entfaellt":
        "No known package database found (dpkg/rpm/pacman/apk) - no package attribution",
    "Nicht als root gestartet: /etc/shadow, fremde Home-Verzeichnisse, private Schluessel anderer Benutzer und "
    "'sshd -T' sind nicht vollstaendig sichtbar. Empfehlung: sudo pqc-inventory":
        "Not started as root: /etc/shadow, other users' home directories, other users' private keys and 'sshd -T' "
        "are not fully visible. Recommendation: sudo pqc-inventory",
    "[report] Einstufung, CBOM und Report": "[report] Classification, CBOM and report",
    "/etc/shadow nicht lesbar - Passwort-Hash-Verfahren nicht erfasst (sudo verwenden)":
        "/etc/shadow not readable - password hash schemes not recorded (use sudo)",
    "WireGuard-Konfiguration %s nicht lesbar (Root noetig)": "WireGuard configuration %s not readable (root needed)",
    "sshd -T lieferte keine effektive Konfiguration (Root noetig?) - nutze sshd_config":
        "sshd -T returned no effective configuration (root needed?) - using sshd_config",
    "   %d Krypto-Objekte in Dateien gefunden": "   %d crypto objects found in files",
    "[keys] Schluessel, Zertifikate, Keystores (nur Metadaten)": "[keys] Keys, certificates, keystores (metadata only)",
    "Handshake-Pruefung lauschender Dienste deaktiviert (--no-probe)":
        "Handshake check of listening services disabled (--no-probe)",
    "Ohne Root sind nur eigene Prozesse in /proc sichtbar": "Without root only own processes are visible in /proc",
    "Prozesse nutzen eine bereits ersetzte (geloeschte) Version einer Krypto-Bibliothek - nach Updates neu starten: %s":
        "Processes use an already replaced (deleted) version of a crypto library - restart after updates: %s",
    "[runtime] Laufzeit: lauschende Dienste und Prozesse mit Krypto-Bibliotheken":
        "[runtime] Runtime: listening services and processes with crypto libraries",
    "   %d moegliche Secrets in %d Dateien": "   %d possible secret(s) in %d file(s)",
    "Secret-Suche: Paket- und Build-Caches mit fremdem Code ausgelassen (%d): %s":
        "Secret search: package and build caches with third-party code left out (%d): %s",
    "gitleaks meldete einen Fehler, Ergebnis fuer %s moeglicherweise unvollstaendig (%s)":
        "gitleaks reported an error, the result for %s may be incomplete (%s)",
    "gitleaks lieferte kein Ergebnis fuer %s (%s)": "gitleaks returned no result for %s (%s)",
    "CA-Buendel ausserhalb des Systemspeichers als Vertrauensanker eingestuft (%d; [abgelaufen/gesamt]): %s":
        "CA bundles outside the system store rated as trust anchors (%d; [expired/total]): %s",
    "Vertrauensanker (CA-Buendel)": "trust anchor (CA bundle)",
    "Zeitlimit ueberschritten": "time limit exceeded",
    "Zeitlimit ueberschritten: %s": "time limit exceeded: %s",
    "nicht ausfuehrbar: %s": "could not be run: %s",
    "vom System beendet (SIGKILL), vermutlich zu wenig Arbeitsspeicher":
        "killed by the system (SIGKILL), probably out of memory",
    "vom System beendet (SIGKILL), vermutlich zu wenig Arbeitsspeicher: %s":
        "killed by the system (SIGKILL), probably out of memory: %s",
    "durch Signal %d beendet": "terminated by signal %d",
    "durch Signal %d beendet: %s": "terminated by signal %d: %s",
    "Exit-Code %s": "exit code %s",
    "Exit-Code %s: %s": "exit code %s: %s",
    "Treffer": "Matches",
    "[secrets] Secrets (redigiert)": "[secrets] Secrets (redacted)",
    "gitleaks nicht installiert - eingebaute Regeln verwendet": "gitleaks not installed - using built-in rules",
    "   %d ELF-Dateien geprueft, %d linken Krypto-Bibliotheken, %d mit eigener/eingebetteter Krypto":
        "   %d ELF files checked, %d link crypto libraries, %d with own/embedded crypto",
    "   %d Krypto-Pakete aus syft-SBOM (ohne Systempakete)": "   %d crypto packages from the syft SBOM (without system packages)",
    "[binaries] Binaries: Linkage an Krypto-Bibliotheken und eingebettete Krypto (Konstanten-Suche)":
        "[binaries] Binaries: linkage to crypto libraries and embedded crypto (constant search)",
    "[libs] Krypto-Bibliotheken und unterstuetzte Verfahren": "[libs] Crypto libraries and supported algorithms",
    "[sbom] SBOM mit syft (alle Paket-Oekosysteme) -> Krypto-Pakete":
        "[sbom] SBOM with syft (all package ecosystems) -> crypto packages",
    "syft lieferte keine SBOM (%s) - Krypto-Pakete aus pip/npm/Maven/Go nur per Dateisystem-Heuristik erfasst":
        "syft returned no SBOM (%s) - crypto packages from pip/npm/Maven/Go recorded by file system heuristics only",
    "syft meldete einen Fehler, SBOM moeglicherweise unvollstaendig (%s)":
        "syft reported an error, the SBOM may be incomplete (%s)",
    "syft nicht installiert - Krypto-Pakete aus pip/npm/Maven/Go nur per Dateisystem-Heuristik erfasst "
    "(install.sh installiert syft)":
        "syft not installed - crypto packages from pip/npm/Maven/Go recorded by file system heuristics only "
        "(install.sh installs syft)",

    # ------------------------------------------------------------------ scanners: names, purposes, roles, details
    "OpenSSL-Systemrichtlinie": "OpenSSL system policy",
    "alle OpenSSL-Anwendungen": "all OpenSSL applications",
    "Passwort-Hashes (/etc/shadow)": "password hashes (/etc/shadow)",
    "Kernel-Modulsignatur": "kernel module signing",
    "Hash %s, Modulsignatur-Schluessel i. d. R. RSA-4096 (Distribution)":
        "hash %s, module signing key usually RSA-4096 (distribution)",
    "%s: %d Konto(en)": "%s: %d account(s)",
    "Standard": "default",
    "SSH-Dienst %s": "SSH service %s",
    # 0012 starttls-probing
    "%s-Dienst %s": "%s service %s",
    "bietet kein STARTTLS an: Verbindungen und Anmeldedaten unverschluesselt":
        "offers no STARTTLS: connections and credentials unencrypted",
    "STARTTLS angeboten, TLS-Handshake fehlgeschlagen": "STARTTLS offered, TLS handshake failed",
    "Klartext-Anmeldung schon vor STARTTLS angeboten": "plaintext login offered before STARTTLS",
    "PQ-Hybrid-Unterstuetzung nicht pruefbar (openssl nicht installiert)":
        "PQ hybrid support not testable (openssl not installed)",
    "PQ-Hybrid-Unterstuetzung nicht pruefbar (Handshake per Python-ssl)":
        "PQ hybrid support not testable (handshake via Python ssl)",
    "Gruppe nicht ermittelbar (Python-ssl): lokale TLS-Bibliothek ohne ML-KEM, Schluesselaustausch daher klassisch":
        "group not determinable (Python ssl): local TLS library without ML-KEM, so the key exchange is classical",
    "Gruppe nicht ermittelbar (Python-ssl): Schluesselaustausch unbekannt":
        "group not determinable (Python ssl): key exchange unknown",
    "Nicht gepruefte Dienste: Adresse gehoert nicht zu diesem Host (nicht-lokal gebunden, z. B. virtuelle HA-IP) - kein Handshake, damit kein fremder Host kontaktiert wird: %s":
        "Services not probed: address does not belong to this host (non-local bind, e.g. an HA virtual IP) - no handshake, so that no other host is contacted: %s",
    "Dienst ohne Verschluesselung an erreichbarer Adresse (kein STARTTLS)":
        "unencrypted service on a reachable address (no STARTTLS)",
    "Dienst ohne Verschluesselung, nur lokal erreichbar (kein STARTTLS)":
        "unencrypted service, reachable only locally (no STARTTLS)",
    "%d private Schluessel, %d vertrauenswuerdige Zertifikate": "%d private keys, %d trusted certificates",
    "Beispiel aus Doku": "example from documentation",
    "Benutzermaterial": "user material",
    "Benutzer %s": "user %s",
    "Bekannte SSH-Server": "known SSH servers",
    "bekannter SSH-Server": "known SSH server",
    "Gebuendelter CA-Store": "bundled CA store",
    "GnuPG-Benutzerschluessel": "GnuPG user key",
    "Keyring der Paketverwaltung": "package manager keyring",
    "Let's-Encrypt-Zertifikat/-Schluessel": "Let's Encrypt certificate/key",
    "SSH-Benutzerschluessel": "SSH user key",
    "SSH-Host-Schluessel": "SSH host key",
    "SSH-Login-Berechtigung": "SSH login authorisation",
    "Secure-Boot-MOK (Modulsignatur)": "Secure Boot MOK (module signing)",
    "Selbstsigniertes Default-Zertifikat (ssl-cert)": "self-signed default certificate (ssl-cert)",
    "Signaturpruefung von Paketquellen": "signature check of package sources",
    "System-TLS (OpenSSL/GnuTLS)": "system TLS (OpenSSL/GnuTLS)",
    "System-TLS (OpenSSL/GnuTLS/NSS)": "system TLS (OpenSSL/GnuTLS/NSS)",
    "System-Zertifikatsspeicher": "system certificate store",
    "Tor-Identitaet": "Tor identity",
    "Vertrauensanker (Mozilla-CA-Store)": "trust anchor (Mozilla CA store)",
    "Zugelassene SSH-Login-Schluessel": "authorised SSH login keys",
    "ssh (Client)": "ssh (client)",
    "sshd (Benutzer-Login)": "sshd (user login)",
    "sshd (OpenSSH-Server)": "sshd (OpenSSH server)",
    "Apache/Nginx/Postfix (Default)": "Apache/Nginx/Postfix (default)",
    "Test-/Beispielmaterial (oeffentlich bekannt)": "test/sample material (publicly known)",
    "OpenPGP-%s": "OpenPGP %s",
    "Hauptschluessel": "primary key",
    "Unterschluessel": "subkey",
    "Standardpasswort/leer": "default/empty password",
    "passwortgeschuetzt": "password-protected",
    "passwortgeschuetzt (Inhalt nicht geprueft)": "password-protected (content not checked)",
    "ohne Passwort": "without password",
    "klist nicht installiert": "klist not installed",
    "verschluesselt (Typ ohne Passwort nicht lesbar)": "encrypted (type not readable without password)",
    "Go-Binary (statisch gelinkte Go-Kryptographie)": "Go binary (statically linked Go cryptography)",
    "Krypto-Konstanten trotz dynamischer Krypto-Bibliothek (Teil-Implementierung)":
        "crypto constants despite a dynamic crypto library (partial implementation)",
    "eigene/statische Krypto-Implementierung (Kandidat)": "own/static crypto implementation (candidate)",
    "statisch eingebettete Krypto-Bibliothek": "statically embedded crypto library",
    "Passwort-Zuweisung": "password assignment",
    "Zugangsdaten in URL": "credentials in URL",
    "eingebaute Regeln": "built-in rules",
    "gitleaks + eingebaute Regeln": "gitleaks + built-in rules",
    "keine": "none",
    "Linux-Kernel Crypto API": "Linux kernel Crypto API",
    "Nettle (hogweed, Public-Key)": "Nettle (hogweed, public key)",
    "AES (T-Tabelle)": "AES (T-table)",
    "MD5 (T-Tabelle)": "MD5 (T-table)",
    "Keccak/SHA-3 (Rundenkonstanten)": "Keccak/SHA-3 (round constants)",
    "Ed25519 (Kurvenparameter d)": "Ed25519 (curve parameter d)",
    "NIST P-256 (Parameter b)": "NIST P-256 (parameter b)",
    "Blowfish (P-Array)": "Blowfish (P-array)",
    "%s...(%d Zeichen)": "%s...(%d characters)",
    "libxcrypt (Passwort-Hashing)": "libxcrypt (password hashing)",
    "installiert": "installed",

    # ------------------------------------------------------------------ 0009: services.py, configs.py (postfix)
    "[configs] Konfigurationen: SSH, TLS-Dienste, VPN, LUKS, Passwort-Hashes, Kerberos, Kernel, Datenbanken, DNSSEC, Kubernetes, Mail, LDAP, Redis, MongoDB": "[configs] Configurations: SSH, TLS services, VPN, LUKS, password hashes, Kerberos, kernel, databases, DNSSEC, Kubernetes, mail, LDAP, Redis, MongoDB",
    "leer": "empty",
    "MD5-Passwortverfahren (password_encryption/md5): auf scram-sha-256 migrieren":
        "MD5 password scheme (password_encryption/md5): migrate to scram-sha-256",
    "Methode %s (%s): Klartextpasswort, nur durch %s geschuetzt": "method %s (%s): plaintext password, protected only by %s",
    "Methode %s ueber %s: Klartextpasswort, Verbindung ohne TLS moeglich":
        "method %s over %s: plaintext password, connection without TLS possible",
    "Methode trust fuer Netzwerkverbindungen (%s): keine Authentisierung":
        "method trust for network connections (%s): no authentication",
    "TLS deaktiviert (ssl = off), Dienst lauscht auf %s: Verbindungen und Passwoerter unverschluesselt":
        "TLS disabled (ssl = off), service listens on %s: connections and passwords unencrypted",
    "TLS deaktiviert (ssl = off), nur lokale Verbindungen": "TLS disabled (ssl = off), local connections only",
    "TLS deaktiviert, Dienst lauscht auf %s: Verbindungen und Passwoerter unverschluesselt":
        "TLS disabled, service listens on %s: connections and passwords unencrypted",
    "TLS deaktiviert, nur lokale Verbindungen": "TLS disabled, local connections only",
    "klassisch gebrochene enctypes erlaubt: %s": "classically broken enctypes allowed: %s",
    "lokale Verbindung": "local connection",
    "pg_hba-Methode md5: bei SCRAM-Passwoertern wird SCRAM verwendet, auf scram-sha-256 umstellen":
        "pg_hba method md5: SCRAM is used for SCRAM passwords, switch to scram-sha-256",
    "DNSSEC=%s": "DNSSEC=%s",
    "caching_sha2_password (MySQL) bzw. ed25519/parsec (MariaDB)": "caching_sha2_password (MySQL) or ed25519/parsec (MariaDB)",
    "postconf nicht verfuegbar: Postfix-Standardwerte (z. B. tls_eecdh_auto_curves) nicht aufgeloest": "postconf not available: Postfix defaults (e.g. tls_eecdh_auto_curves) not resolved",
    "smtpd bietet kein TLS an (smtpd_tls_security_level=%s, kein Zertifikat)": "smtpd offers no TLS (smtpd_tls_security_level=%s, no certificate)",
    "tls_eecdh_auto_curves nicht ermittelt: OpenSSL-/Postfix-Standard": "tls_eecdh_auto_curves not determined: OpenSSL/Postfix default",
    "veraltete Protokolle nicht ausgeschlossen (%s): %s": "outdated protocols not excluded (%s): %s",
    "%s Authentisierung (%s)": "%s authentication (%s)",
    "%s: secrets-encryption aktiv, Konfiguration %s nicht lesbar": "%s: secrets-encryption active, configuration %s not readable",
    "%sSchluesselaustausch: Go-Standard der etcd-Version %s - per Live-Handshake (Port 2379) bestaetigen": "%skey exchange: Go default of etcd version %s - confirm with a live handshake (port 2379)",
    "Schluesselaustausch: Go-Standard der etcd-Version %s - per Live-Handshake (Port 2379) bestaetigen": "key exchange: Go default of etcd version %s - confirm with a live handshake (port 2379)",
    ", Schluessel %d Bit": ", key %d bits",
    ": MariaDB-Standard mysql_native_password ist SHA-1-basiert": ": MariaDB default mysql_native_password is SHA-1-based",
    "Algorithmen: %s; Signierung: %s": "algorithms: %s; signing: %s",
    "DNSSEC-Richtlinie %s (BIND)": "DNSSEC policy %s (BIND)",
    "DNSSEC-Richtlinie (Knot DNS)": "DNSSEC policy (Knot DNS)",
    "DNSSEC-Schluessel %s %s (Key-Tag %s)": "DNSSEC key %s %s (key tag %s)",
    "DNSSEC-Validierung (BIND)": "DNSSEC validation (BIND)",
    "DNSSEC-Validierung (Unbound)": "DNSSEC validation (Unbound)",
    "DNSSEC-Validierung (systemd-resolved)": "DNSSEC validation (systemd-resolved)",
    "DNSSEC-Validierung aus: DNS-Antworten unauthentisiert": "DNSSEC validation off: DNS answers unauthenticated",
    " (Dateibaum-Scan)": " (file tree scan)",
    "KMS-Plugin %s%s: Schluesselverwaltung extern - Verfahren des KMS pruefen": "KMS plugin %s%s: external key management - check the KMS algorithms",
    "Kerberos-Keytab %s": "Kerberos keytab %s",
    "Kerberos-Keytab %s nicht lesbar - enctypes nicht erfasst (sudo verwenden)": "Kerberos keytab %s not readable - enctypes not recorded (use sudo)",
    "Kubernetes 1.32: spaete Patch-Releases ggf. mit Go 1.24 gebaut (X25519MLKEM768 statt Kyber-Draft) - beides PQ-Hybrid": "Kubernetes 1.32: late patch releases possibly built with Go 1.24 (X25519MLKEM768 instead of the Kyber draft) - both PQ hybrid",
    "Kubernetes-Version unbekannt: Go-Standard-Schluesselaustausch nicht ableitbar%s": "Kubernetes version unknown: Go default key exchange cannot be derived%s",
    "Kubernetes: EncryptionConfiguration %s nicht auswertbar (Format unbekannt)": "Kubernetes: EncryptionConfiguration %s cannot be evaluated (unknown format)",
    "Kubernetes: EncryptionConfiguration %s nicht lesbar (Root noetig?)": "Kubernetes: EncryptionConfiguration %s not readable (root needed?)",
    "PKINIT aktiv: Zertifikate/DH der Erstanmeldung sind quantum-unsicher (RSA/ECC/DH)": "PKINIT active: certificates/DH of the initial login are quantum-vulnerable (RSA/ECC/DH)",
    "Plugin je Benutzer in der Datenbank pruefen (mysql.user / mysql.global_priv)%s": "check the plugin per user in the database (mysql.user / mysql.global_priv)%s",
    "PostgreSQL < 12: keine TLS-Mindestversion einstellbar (TLS 1.0/1.1 moeglich)": "PostgreSQL < 12: no minimum TLS version configurable (TLS 1.0/1.1 possible)",
    "PostgreSQL < 18 akzeptiert nur eine Kurve (ssl_ecdh_curve): kein PQ-Hybrid moeglich, Upgrade auf >= 18 mit ssl_groups einplanen": "PostgreSQL < 18 accepts only one curve (ssl_ecdh_curve): no PQ hybrid possible, plan an upgrade to >= 18 with ssl_groups",
    "PostgreSQL-Version unbekannt: TLS-Gruppen nicht ermittelbar (Standard <18: prime256v1)": "PostgreSQL version unknown: TLS groups cannot be determined (default <18: prime256v1)",
    "PostgreSQL: hba_file %s hat keinen pg_hba-Namen - nicht nach raw/ kopiert": "PostgreSQL: hba_file %s has no pg_hba name - not copied to raw/",
    "PostgreSQL: pg_hba.conf zu %s nicht lesbar (Root noetig?)": "PostgreSQL: pg_hba.conf for %s not readable (root needed?)",
    "Ressourcen": "resources",
    "Schluessel: %s; Zonen: %s": "keys: %s; zones: %s",
    "Schluesselaustausch aus Kubernetes-Version abgeleitet (Go-Standard) - per Live-Handshake bestaetigen": "key exchange derived from the Kubernetes version (Go default) - confirm with a live handshake",
    "Schreib-Provider %s%s%s; weitere: %s": "write provider %s%s%s; others: %s",
    "Schreib-Provider %s, Schluessel %d Bit; weitere: %s": "write provider %s, key %d bits; others: %s",
    "Schreib-Provider identity: %s unverschluesselt in etcd gespeichert": "write provider identity: %s stored unencrypted in etcd",
    "Secrets unverschluesselt in etcd gespeichert (kein --encryption-provider-config)": "secrets stored unencrypted in etcd (no --encryption-provider-config)",
    "Standard (Build-abhaengig, meist no)": "default (build-dependent, usually no)",
    "Standard-Authentisierungsplugin nicht konfiguriert (%s-Standard: %s)": "default authentication plugin not configured (%s default: %s)",
    "Standard-Authentisierungsplugin: %s": "default authentication plugin: %s",
    "TLS-Gruppen nicht konfiguriert: OpenSSL-Standard der Bibliothek (mit OpenSSL >= 3.5 X25519MLKEM768) - siehe OpenSSL-Systemrichtlinie bzw. Live-Handshake": "TLS groups not configured: OpenSSL default of the library (X25519MLKEM768 with OpenSSL >= 3.5) - see the OpenSSL system policy or the live handshake",
    "TLS-Mindestversion %s erlaubt veraltete Protokolle (TLS 1.0/1.1)": "minimum TLS version %s allows outdated protocols (TLS 1.0/1.1)",
    "Teilscan scan_dnssec fehlgeschlagen: %s": "Partial scan scan_dnssec failed: %s",
    "Validierung %s; Vertrauensanker: %s": "validation %s; trust anchors: %s",
    "Vertrauensanker der Root-Zone (RSA): Migration durch IANA/Root-Zone-Betreiber": "root zone trust anchor (RSA): migration by IANA/the root zone operators",
    "Zone %s, %s (Flags %s), %s": "zone %s, %s (flags %s), %s",
    "aescbc: von Kubernetes wegen Padding-Oracle-Anfaelligkeit nicht empfohlen - secretbox oder KMS v2": "aescbc: not recommended by Kubernetes because of padding-oracle weakness - secretbox or KMS v2",
    "aesgcm: Schluessel muss alle 200.000 Schreibvorgaenge rotiert werden": "aesgcm: key must be rotated every 200,000 writes",
    "aktiv": "active",
    "an": "on",
    "dnssec-validation %s; Vertrauensanker: %s": "dnssec-validation %s; trust anchors: %s",
    "eingebauter Root-KSK": "built-in root KSK",
    "enctypes nicht ermittelt (%s)": "enctypes not determined (%s)",
    "enctypes: %s": "enctypes: %s",
    "etcd-Verschluesselung %s (%s)": "etcd encryption %s (%s)",
    "etcd-Verschluesselung secrets (kube-apiserver)": "etcd encryption secrets (kube-apiserver)",
    "force_pqc aktiv: nur PQC-Gruppen erlaubt": "force_pqc active: only PQC groups allowed",
    "kein --encryption-provider-config: Provider identity": "no --encryption-provider-config: provider identity",
    "kein ssl_cert konfiguriert: MariaDB < 11.4 bietet dann kein TLS an (ab 11.4 automatisches Zertifikat) - Version und have_ssl pruefen": "no ssl_cert configured: MariaDB < 11.4 then offers no TLS (automatic certificate from 11.4) - check the version and have_ssl",
    "keine erkannt": "none detected",
    "keiner": "none",
    "klist fehlt": "klist missing",
    "klist nicht installiert - enctypes der Keytab %s nicht erfasst": "klist not installed - enctypes of keytab %s not recorded",
    "konfiguriert": "configured",
    "nicht aktiv": "not active",
    "nicht lesbar": "not readable",
    "password_encryption=%s; pg_hba: %s": "password_encryption=%s; pg_hba: %s",
    "require_secure_transport nicht gesetzt: unverschluesselte Verbindungen erlaubt": "require_secure_transport not set: unencrypted connections allowed",
    "ssl_ecdh_curve=%s ungueltig: PostgreSQL < 18 akzeptiert nur eine klassische Kurve (TLS startet so nicht)": "ssl_ecdh_curve=%s invalid: PostgreSQL < 18 accepts only one classical curve (TLS does not start like this)",
    "supported_enctypes nicht gesetzt: MIT-Standard (AES) angenommen": "supported_enctypes not set: MIT default (AES) assumed",
    "supported_enctypes: %s; master_key_type: %s": "supported_enctypes: %s; master_key_type: %s",
    "tls_version erlaubt TLS 1.0/1.1: %s": "tls_version allows TLS 1.0/1.1: %s",
    "Kerberos KDC (%s)": "Kerberos KDC (%s)",
    # ------------------------------------------------------------------ image / root filesystem scan (0008)
    "Image-Scan von %s: offline, nichts aus dem Image wird ausgefuehrt; Pfade sind Pfade im Image, Symlinks werden "
    "innerhalb des Images aufgeloest":
        "Image scan of %s: offline, nothing from the image is executed; paths are paths inside the image, symlinks "
        "are resolved inside the image",
    # ------------------------------------------------------------------ user-path fixes (0017)
    "Fruehere pqc-inventory-Ausgaben nicht gescannt (%d): %s":
        "Earlier pqc-inventory outputs not scanned (%d): %s",
    "Werkzeuge nicht installiert, weniger Ergebnisse: %s - install.sh installiert sie":
        "Tools not installed, fewer results: %s - install.sh installs them",
    "Image mit rpm-Datenbank, aber rpm ist auf dem scannenden Host nicht installiert - Paketzuordnung entfaellt":
        "Image with an rpm database, but rpm is not installed on the scanning host - no package attribution",
    "Nicht als root gestartet: Dateien im Image, die nur root lesen darf (z. B. /etc/shadow, private Schluessel), "
    "sind ggf. nicht sichtbar":
        "Not started as root: files in the image that only root may read (e.g. /etc/shadow, private keys) may not "
        "be visible",
    "KexAlgorithms aendert nur den OpenSSH-Standard (+/-/^): effektive Liste nicht aufgeloest":
        "KexAlgorithms only modifies the OpenSSH default (+/-/^): effective list not resolved",
    "KexAlgorithms nicht gesetzt: OpenSSH-Standard der installierten Version":
        "KexAlgorithms not set: OpenSSH default of the installed version",
    "Image-Scan: %s nicht ausgefuehrt - OpenSSH-Standardwerte nicht aufgeloest, nur explizite Werte aus %s":
        "Image scan: %s not run - OpenSSH defaults not resolved, explicit values from %s only",
    "%s (nur explizite Werte, Image)": "%s (explicit values only, image)",
    "Image-Scan: Laufzeitpruefung (Prozesse, lauschende Dienste, Handshakes) entfaellt - das Image laeuft nicht":
        "Image scan: runtime checks (processes, listening services, handshakes) do not apply - the image is not "
        "running",
    "Image-Scan: unterstuetzte Verfahren der Bibliotheken nur aus Symboltabellen (readelf); openssl list, ssh -Q, "
    "gnutls-cli und gpg beschreiben den scannenden Host und entfallen":
        "Image scan: algorithms supported by libraries taken from symbol tables only (readelf); openssl list, ssh -Q, "
        "gnutls-cli and gpg describe the scanning host and are skipped",
    # ------------------------------------------------------------------ image archives / OCI layouts (0013)
    'Image-Scan von %s (%s, %s, %d Layer): offline entpackt in ein privates Temp-Verzeichnis, nichts aus dem Image wird ausgefuehrt; Pfade sind Pfade im Image':
        'Image scan of %s (%s, %s, %d layers): unpacked offline into a private temporary directory, nothing from the image is executed; paths are paths inside the image',
    'Image entpacken: %d %s nicht angelegt':
        'Image unpacking: %d %s not created',
    'Geraetedateien, FIFOs und Sockets':
        'device files, FIFOs and sockets',
    'Hardlinks ohne Ziel im Image':
        'hardlinks without a target in the image',
    'Eintraege mit ungueltigem Namen (z. B. Whiteout .wh..)':
        'entries with an invalid name (e.g. whiteout .wh..)',
    'Eintraege tiefer als 256 Verzeichnisebenen':
        'entries deeper than 256 directory levels',
    'Image zu aufwendig zu entpacken (Symlink-Ketten): mehr als %d Aufloesungsschritte':
        'image too expensive to unpack (symlink chains): more than %d resolution steps',
    'Image-Konfiguration %s ohne rootfs.diff_ids: Layer nicht pruefbar':
        'image configuration %s without rootfs.diff_ids: layers cannot be verified',
    'Image-Manifest %s hat kein erwartetes Format':
        'image manifest %s has an unexpected format',
    'Image-Archiv hat ein unerwartetes Format (%s: %s)':
        'image archive has an unexpected format (%s: %s)',
    '- Image-Scan (`--image`) ist **read-only** und vollstaendig offline: das Archiv wird nur gelesen, die Layer werden in ein privates Temp-Verzeichnis entpackt und danach geloescht, nichts aus dem Image wird ausgefuehrt.':
        '- The image scan (`--image`) is **read-only** and fully offline: the archive is only read, the layers are unpacked into a private temporary directory that is deleted afterwards, nothing from the image is executed.',
    'Eintraege unter einer Datei statt einem Verzeichnis':
        'entries below a file instead of a directory',
    'leere Symlinks':
        'empty symlinks',
    'Archiv enthaelt mehrere Images/Plattformen - mit --image-ref bzw. --platform waehlen: %s':
        'archive contains several images/platforms - choose one with --image-ref or --platform: %s',
    'Ungueltiger Digest im Image: %s':
        'invalid digest in the image: %s',
    'Digest stimmt nicht: %s (erwartet %s, gelesen %s)':
        'digest mismatch: %s (expected %s, read %s)',
    'manifest.json hat kein erwartetes Format':
        'manifest.json has an unexpected format',
    'Image-Konfiguration %s hat kein erwartetes Format':
        'image configuration %s has an unexpected format',
    'Kein Image im Archiv gefunden':
        'no image found in the archive',
    'Kein Image passt zu --image-ref/--platform. Im Archiv: %s':
        'no image matches --image-ref/--platform. In the archive: %s',
    'Image zu gross: %s ueberschreitet die Grenze (--image-max-gb)':
        'image too large: %s exceeds the limit (--image-max-gb)',
    'Datei fehlt im Image: %s':
        'file missing in the image: %s',
    '%s ist zu gross (> %d MB)':
        '%s is too large (> %d MB)',
    '%s ist kein gueltiges JSON (%s)':
        '%s is not valid JSON (%s)',
    'Image-Index zu tief verschachtelt':
        'image index nested too deeply',
    'Image-Archiv enthaelt mehr als %d Images':
        'image archive contains more than %d images',
    'Image hat mehr als %d Dateien (Schutz gegen Inode-Bomben)':
        'image has more than %d files (inode bomb protection)',
    'Image zu gross: entpackt mehr als %d GB (--image-max-gb)':
        'image too large: unpacks to more than %d GB (--image-max-gb)',
    'Layer %s ist zstd-komprimiert: Python >= 3.14 oder das Werkzeug zstd noetig (oder umkomprimieren: skopeo copy --dest-compress-format gzip)':
        'layer %s is zstd-compressed: needs Python >= 3.14 or the zstd tool (or recompress: skopeo copy --dest-compress-format gzip)',
    '--image %s ist weder Datei noch Verzeichnis':
        '--image %s is neither a file nor a directory',
    'Image hat mehr als %d Layer':
        'image has more than %d layers',
    'Image-Konfiguration passt nicht zum Manifest: %d diff_ids, %d Layer':
        'image configuration does not match the manifest: %d diff_ids, %d layers',
    'Kein Image-Archiv (tar) und kein Image-Verzeichnis: %s (%s)':
        'not an image archive (tar) and not an image directory: %s (%s)',
    'Image-Archiv beschaedigt: %s (%s)':
        'image archive damaged: %s (%s)',
    'Layer %s beschaedigt oder nicht lesbar (%s)':
        'layer %s damaged or unreadable (%s)',
    '%s ist weder OCI-Layout (oci-layout, index.json) noch Docker-Archiv (manifest.json)':
        '%s is neither an OCI layout (oci-layout, index.json) nor a Docker archive (manifest.json)',
    'Layer-Blob fehlt im Archiv: %s':
        'layer blob missing in the archive: %s',
    'Image-Archiv hat mehr als %d Eintraege':
        'image archive has more than %d entries',
    'Verschluesselter Layer %s wird nicht unterstuetzt':
        'encrypted layer %s is not supported',
    'Layer-Eintrag groesser als angegeben: %s':
        'layer entry larger than declared: %s',
    'Image-Archiv oder OCI-Layout offline scannen (docker save, podman save, skopeo copy oci:/oci-archive:); Layer werden in ein privates Temp-Verzeichnis entpackt, nichts wird ausgefuehrt':
        'scan an image archive or OCI layout offline (docker save, podman save, skopeo copy oci:/oci-archive:); layers are unpacked into a private temporary directory, nothing is executed',
    'Image im Archiv waehlen, wenn es mehrere enthaelt (Tag oder Digest)':
        'choose the image when the archive contains several (tag or digest)',
    'Plattform eines Multi-Plattform-Images waehlen, z. B. linux/arm64':
        'choose the platform of a multi-platform image, e.g. linux/arm64',
    'max. entpackte Groesse des Images in GB (Standard: 16)':
        'max. unpacked size of the image in GB (default: 16)',
    '--image-ref und --platform gelten nur mit --image':
        '--image-ref and --platform only apply with --image',
    '--root %s ist ein Image-Archiv/OCI-Layout, kein Root-Dateisystem: --image %s verwenden':
        '--root %s is an image archive/OCI layout, not a root file system: use --image %s',
    '[pqc-inventory] Entpacke Image %s ...':
        '[pqc-inventory] Unpacking image %s ...',
    '--image und --root schliessen sich aus':
        '--image and --root are mutually exclusive',
    '--image-max-gb muss mindestens 1 sein':
        '--image-max-gb must be at least 1',
    'Image nicht entpackbar: %s':
        'image cannot be unpacked: %s',
    'Image %s (%s), %s (offline, nicht ausgefuehrt)':
        'Image %s (%s), %s (offline, not run)',
    # ------------------------------------------------------------ 0011 Dovecot, Exim, OpenLDAP, Redis, MongoDB
    "Dovecot Authentisierung (%s)": "Dovecot authentication (%s)",
    "auth_mechanisms: %s; Passwortschema: %s": "auth_mechanisms: %s; password scheme: %s",
    "Exim SMTP-AUTH (%s)": "Exim SMTP AUTH (%s)",
    "OpenLDAP Passwortspeicherung (%s)": "OpenLDAP password storage (%s)",
    "OpenLDAP-Client (%s)": "OpenLDAP client (%s)",
    "requirepass: %s; ACL-Benutzer: %d; aclfile: %s": "requirepass: %s; ACL users: %d; aclfile: %s",
    "gesetzt": "set",
    "MongoDB Authentisierung (%s)": "MongoDB authentication (%s)",
    "authenticationMechanisms: %s; authorization: %s": "authenticationMechanisms: %s; authorization: %s",
    "ssl_min_protocol erlaubt TLS 1.0/1.1: %s": "ssl_min_protocol allows TLS 1.0/1.1: %s",
    "Klartext-Anmeldung (PLAIN/LOGIN) ohne TLS erlaubt (%s)": "cleartext login (PLAIN/LOGIN) allowed without TLS (%s)",
    "Passwortschema nicht konfiguriert (passdb-Standard, Benutzerdatenbank pruefen)": "password scheme not configured (passdb default, check the user database)",
    "tls_certificate nicht gesetzt: STARTTLS wird nicht angeboten bzw. schlaegt fehl": "tls_certificate not set: STARTTLS is not offered or fails",
    "Exim mit GnuTLS: Gruppen und Protokolle ueber die Prioritaetszeichenkette tls_require_ciphers (tls_eccurve wirkt nicht)": "Exim with GnuTLS: groups and protocols come from the tls_require_ciphers priority string (tls_eccurve has no effect)",
    "TLS 1.0/1.1 ausdruecklich erlaubt (openssl_options / tls_require_ciphers)": "TLS 1.0/1.1 explicitly allowed (openssl_options / tls_require_ciphers)",
    "kein TLS-Zertifikat (TLSCertificateFile): weder StartTLS noch ldaps": "no TLS certificate (TLSCertificateFile): neither StartTLS nor ldaps",
    "TLSProtocolMin %s erlaubt %s": "TLSProtocolMin %s allows %s",
    "security tls=/ssf= nicht gesetzt: Simple Bind ohne TLS auf ldap:// moeglich": "security tls=/ssf= not set: simple bind without TLS possible on ldap://",
    "rootpw im Klartext in der Konfiguration": "rootpw in cleartext in the configuration",
    "TLS_PROTOCOL_MIN %s erlaubt %s": "TLS_PROTOCOL_MIN %s allows %s",
    "URI ldap:// ohne TLS (StartTLS muss die Anwendung anfordern)": "URI ldap:// without TLS (the application has to request StartTLS)",
    "tls-protocols erlaubt TLS 1.0/1.1: %s": "tls-protocols allows TLS 1.0/1.1: %s",
    "Passwort im Klartext in der Konfigurationsdatei (requirepass bzw. ACL >passwort)": "password in cleartext in the configuration file (requirepass or ACL >password)",
    "ACL-Passwoerter als ungesalzenes SHA-256 gespeichert (schneller Hash)": "ACL passwords stored as unsalted SHA-256 (fast hash)",
    "keine Authentisierung konfiguriert (kein requirepass, keine ACL-Benutzer)": "no authentication configured (no requirepass, no ACL users)",
    "disabledProtocols: none - TLS 1.0/1.1 wieder erlaubt": "disabledProtocols: none - TLS 1.0/1.1 allowed again",
    "net.tls.mode %s: unverschluesselte Verbindungen weiterhin erlaubt": "net.tls.mode %s: unencrypted connections still allowed",
    "authenticationMechanisms nicht gesetzt: Standard SCRAM-SHA-1 und SCRAM-SHA-256": "authenticationMechanisms not set: default SCRAM-SHA-1 and SCRAM-SHA-256",
    "security.authorization nicht aktiviert: Zugriff ohne Anmeldung": "security.authorization not enabled: access without login",
    "security.authorization nicht aktiviert und mongod lauscht auf %s: Zugriff ohne Anmeldung": "security.authorization not enabled and mongod listens on %s: access without login",
    "allen Schnittstellen": "all interfaces",
    "Exim: Split-Konfiguration ohne config.autogenerated - Reihenfolge der conf.d-Teile angenommen": "Exim: split configuration without config.autogenerated - conf.d part order assumed",
    "tls_advertise_hosts leer: STARTTLS wird nicht angeboten": "tls_advertise_hosts empty: STARTTLS is not offered",
    "TLS nicht konfiguriert, slapd lauscht auf ldap://: Bind-Passwoerter unverschluesselt": "TLS not configured, slapd listens on ldap://: bind passwords unencrypted",
    "TLS_REQCERT %s: Server-Zertifikat wird nicht geprueft (Man-in-the-Middle)": "TLS_REQCERT %s: server certificate is not verified (man-in-the-middle)",
    "Klartext-Port %s zusaetzlich zu tls-port %s offen": "cleartext port %s open in addition to tls-port %s",
    "tls-replication nicht aktiv: Replikation unverschluesselt": "tls-replication not enabled: replication unencrypted",
    "MongoDB: %s ist keine YAML-Konfiguration (Format vor 2.6) - nicht ausgewertet": "MongoDB: %s is not a YAML configuration (pre-2.6 format) - not evaluated",
    "TLS deaktiviert (ssl = no), Dienst lauscht auf %s: E-Mails und Anmeldungen unverschluesselt": "TLS disabled (ssl = no), service listens on %s: mail and logins unencrypted",
    "ssl = yes ohne Pflicht: Klartextverbindungen (ohne STARTTLS) moeglich": "ssl = yes without requirement: cleartext connections (without STARTTLS) possible",
    "AUTH %s auch ohne TLS angeboten (keine server_advertise_condition auf $tls_in_cipher)": "AUTH %s also offered without TLS (no server_advertise_condition on $tls_in_cipher)",
    "TLS deaktiviert (tls-port 0), Dienst lauscht auf %s: Daten und Passwoerter unverschluesselt": "TLS disabled (tls-port 0), service listens on %s: data and passwords unencrypted",
    "TLS deaktiviert, mongod lauscht auf %s: Daten und Anmeldungen unverschluesselt": "TLS disabled, mongod listens on %s: data and logins unencrypted",
    "2.3 (oder Standardwerte)": "2.3 (or defaults)",
    "Konfigurationsdateien": "configuration files",
}

# Fixed texts of the report and CLI themselves (headings, column names, sentences). Used only by ``Translator()``
# calls in output.py/cli.py, never to match text from a host, so a certificate called "Datei, Pfad" stays as it is.
UI = {
    # ------------------------------------------------------------------ report.md (output.build_report)
    "# Krypto-Inventar (CBOM) – %s\n": "# Crypto inventory (CBOM) – %s\n",
    "Eigenschaft": "Property",
    "Wert": "Value",
    "Betriebssystem": "Operating system",
    "Kernel / Architektur": "Kernel / architecture",
    "Scan-Zeitpunkt (UTC)": "Scan time (UTC)",
    "Dauer": "Duration",
    "Ausgefuehrt als": "Run as",
    "Benutzer (eingeschraenkt)": "user (restricted)",
    "Werkzeug": "Tool",
    "Secret-Scanner": "Secret scanner",
    "\n## 1. Zusammenfassung\n": "\n## 1. Summary\n",
    "Es wurden **%d Fundstellen**, **%d unterschiedliche Verfahren** und **%d Krypto-Bibliotheken** erfasst. "
    "**%d Fundstellen** verwenden quantum-unsichere oder bereits klassisch gebrochene Verfahren.\n":
        "Recorded **%d findings**, **%d distinct algorithms** and **%d crypto libraries**. "
        "**%d findings** use quantum-vulnerable or already classically broken algorithms.\n",
    "Fundstellen": "Findings",
    "Prioritaet": "Priority",
    "\n**PQC-Bereitschaft der Plattform**\n": "\n**PQC readiness of the platform**\n",
    "unterstuetzt ML-KEM/ML-DSA (PQC vorhanden)": "supports ML-KEM/ML-DSA (PQC available)",
    "**keine PQC-Verfahren** verfuegbar - OpenSSL >= 3.5 oder oqs-provider noetig":
        "**no PQC algorithms** available - OpenSSL >= 3.5 or oqs-provider needed",
    "PQ-Hybrid-Schluesselaustausch verfuegbar (%s)": "PQ hybrid key exchange available (%s)",
    "kein PQ-Hybrid-Schluesselaustausch (OpenSSH >= 9.0 fuer sntrup761, >= 9.9 fuer ML-KEM)":
        "no PQ hybrid key exchange (OpenSSH >= 9.0 for sntrup761, >= 9.9 for ML-KEM)",
    "- Bibliotheken mit PQC-Verfahren: %s": "- Libraries with PQC algorithms: %s",
    "**keine**": "**none**",
    "- System-Crypto-Policy: %s": "- System crypto policy: %s",
    "\n**PQC-Vertrauenslage (Stand 2026-12)**\n": "\n**PQC confidence (as of 2026-12)**\n",
    "Keine PQC-Verfahren gefunden. Die Gitter-Ergebnisse vom 2026-11 aendern daran nichts: RSA/ECC bleiben durch "
    "Shor gebrochen, die Migration hat Vorrang.":
        "No PQC algorithms found. The 2026-11 lattice results do not change this: RSA/ECC remain broken by Shor, "
        "migration has priority.",
    "\n🔶 Strukturierte Gitterverfahren (%s) bleiben empfohlen und quantum-resistent eingestuft. Seit 2026-11-30 gibt "
    "es aber einen theoretischen Quantenangriff mit quasi-polynomieller Laufzeit auf Modul-Gitter; fuer die genormten "
    "Parameter ist er laut CIRG weit von praktisch. Empfehlung: hoechste Stufe (ML-KEM-1024/ML-DSA-87), Hybride mit "
    "anderer mathematischer Basis, Krypto-Agilitaet; fuer langlebige Signaturen hashbasierte Verfahren (SLH-DSA, "
    "LMS/XMSS). Details: `docs/pqc-vertrauenslage.md`.":
        "\n🔶 Structured lattice schemes (%s) remain recommended and classified as quantum-resistant. Since "
        "2026-11-30, however, there is a theoretical quantum attack with quasi-polynomial running time on module "
        "lattices; according to CIRG it is far from practical for the standardised parameters. Recommendation: "
        "highest level (ML-KEM-1024/ML-DSA-87), hybrids with a different mathematical basis, crypto-agility; "
        "hash-based schemes (SLH-DSA, LMS/XMSS) for long-lived signatures. Details (German): "
        "`docs/pqc-vertrauenslage.md`.",
    "\n## 2. Migrationsprioritaeten\n": "\n## 2. Migration priorities\n",
    "Bewertung nach Bedrohung (Shor > Grover), Harvest-now-decrypt-later-Risiko (Schluesselaustausch an erreichbaren "
    "Diensten zuerst), Lebensdauer (Gueltigkeit ueber 2030) und Migrierbarkeit. Zeitrahmen orientieren sich an NSA "
    "CNSA 2.0 (Netzwerkgeraete/Web/Cloud: PQC bevorzugt ab 2025, ausschliesslich bis 2033) und dem EU-PQC-Fahrplan "
    "(Hochrisiko-Systeme bis 2030). Die NSA hat am 2026-12-02 die beschleunigte Umstellung empfohlen; erster Schritt "
    "ist genau dieses Inventar.\n":
        "Rated by threat (Shor > Grover), harvest-now-decrypt-later risk (key exchange on reachable services first), "
        "lifetime (validity beyond 2030) and migratability. Time frames follow NSA CNSA 2.0 (network equipment/web/"
        "cloud: PQC preferred from 2025, exclusive by 2033) and the EU PQC roadmap (high-risk systems by 2030). On "
        "2026-12-02 the NSA advised an accelerated transition; its first step is exactly this inventory.\n",
    "Befund": "Finding",
    "Art": "Kind",
    "Anzahl": "Count",
    "Beispiele": "Examples",
    "Empfehlung": "Recommendation",
    "sofort ersetzen, dann %s": "replace immediately, then %s",
    "\n## 3. Verfahren\n": "\n## 3. Algorithms\n",
    "### 3.1 In Verwendung (Schluessel, Zertifikate, Protokolle, Binaries, Konfigurationen)\n":
        "### 3.1 In use (keys, certificates, protocols, binaries, configurations)\n",
    "Verfahren": "Algorithm",
    "Primitive": "Primitive",
    "Basis": "Basis",
    "NIST-Level": "NIST level",
    "Fundorte": "Locations",
    "gefunden in": "Found in",
    "ja": "yes",
    "nein": "no",
    "\n### 3.2 Von Bibliotheken unterstuetzt (nicht zwingend genutzt)\n":
        "\n### 3.2 Supported by libraries (not necessarily used)\n",
    "\n## 4. Kryptographische Bibliotheken\n": "\n## 4. Cryptographic libraries\n",
    "Bibliothek": "Library",
    "Paket/Version": "Package/version",
    "Pfad(e)": "Path(s)",
    "linkende Binaries": "Linking binaries",
    "laufende Prozesse": "Running processes",
    "#Verfahren": "#algorithms",
    "davon quantum-unsicher/gebrochen": "Of which quantum-vulnerable/broken",
    "\nVollstaendige Listen: `raw/libs/`, `raw/binaries/linked-crypto.tsv`, `raw/runtime/processes-crypto-libs.txt`.":
        "\nFull lists: `raw/libs/`, `raw/binaries/linked-crypto.tsv`, `raw/runtime/processes-crypto-libs.txt`.",
    "\n## 5. Binaries mit eigener oder eingebetteter Kryptographie\n":
        "\n## 5. Binaries with own or embedded cryptography\n",
    "Erkennung ueber Byte-Signaturen bekannter Konstanten (AES-S-Box, SHA-2-Rundenkonstanten, Ed25519/P-256-Parameter, "
    "ML-KEM/ML-DSA-zetas ...), eingebettete Versionsstrings (OpenSSL, BoringSSL, mbed TLS ...) und Go-Build-Info. "
    "%d ELF-Dateien geprueft. Konstanten sind Indizien, keine Beweise.\n":
        "Detected via byte signatures of known constants (AES S-box, SHA-2 round constants, Ed25519/P-256 parameters, "
        "ML-KEM/ML-DSA zetas ...), embedded version strings (OpenSSL, BoringSSL, mbed TLS ...) and Go build info. "
        "%d ELF files checked. Constants are indications, not proof.\n",
    "Binary": "Binary",
    "Pfad": "Path",
    "Paket": "Package",
    "Einordnung": "Classification",
    "Konstanten": "Constants",
    "eingebettet": "Embedded",
    "linkt": "Links",
    "\n... %d weitere in der CBOM.": "\n... %d more in the CBOM.",
    "\n## 6. Protokolle und Konfigurationen\n": "\n## 6. Protocols and configurations\n",
    "Dienst/Konfiguration": "Service/configuration",
    "Programm": "Program",
    "erreichbar": "Reachable",
    "Schluesselaustausch (Praeferenz)": "Key exchange (preference)",
    "Status KEX": "KEX status",
    "Authentisierung": "Authentication",
    "Gesamt": "Overall",
    "Hinweise": "Notes",
    "Objekt": "Object",
    "Typ": "Type",
    "Details": "Details",
    "\n## 7. Zertifikate\n": "\n## 7. Certificates\n",
    "%d Zertifikate gesamt, davon %d in CA-Stores (Vertrauensanker) und %d sonstige.\n":
        "%d certificates in total: %d in CA stores (trust anchors), %d other(s).\n",
    "Subject (CN)": "Subject (CN)",
    "Schluessel": "Key",
    "Signatur": "Signature",
    "gueltig bis": "Valid until",
    "selbstsigniert": "Self-signed",
    "genutzt von": "Used by",
    "\n**CA-Stores** (`%s`): Verteilung nach Schluessel/Signatur\n":
        "\n**CA stores** (`%s`): distribution by key/signature\n",
    "\n## 8. Schluessel\n": "\n## 8. Keys\n",
    "Algorithmus": "Algorithm",
    "Bit": "Bits",
    "Format": "Format",
    "Eigentuemer/Rechte": "Owner/mode",
    "Fingerprint": "Fingerprint",
    "\n... %d weitere in der CBOM / findings.csv.": "\n... %d more in the CBOM / findings.csv.",
    "\nPrivate Schluessel werden nie ausgelesen oder ausgegeben; erfasst sind nur Metadaten und der Fingerprint des "
    "oeffentlichen Teils (SPKI-SHA256 bzw. OpenSSH-Fingerprint).":
        "\nPrivate keys are never read out or output; only metadata and the fingerprint of the public part "
        "(SPKI SHA-256 or OpenSSH fingerprint) are recorded.",
    "\n## 9. Secrets (redigiert)\n": "\n## 9. Secrets (redacted)\n",
    "Regel": "Rule",
    "Datei": "File",
    "Zeile": "Line",
    "Hinweis (gekuerzt)": "Hint (truncated)",
    "Keine Secrets gefunden.": "No secrets found.",
    "\n## 10. Methodik, Werkzeuge, Einschraenkungen\n": "\n## 10. Methodology, tools, limitations\n",
    "- Scan ist **read-only**; einzige Netzzugriffe sind optionale Handshakes gegen lauschende Dienste auf diesem Host "
    "(`--no-probe` schaltet ab).":
        "- The scan is **read-only**; the only network access is optional handshakes against services listening on "
        "this host (`--no-probe` turns them off).",
    "- Image-Scan (`--root`) ist **read-only** und vollstaendig offline: keine Netzzugriffe, nichts aus dem Image "
    "wird ausgefuehrt.":
        "- The image scan (`--root`) is **read-only** and fully offline: no network access, nothing from the image is "
        "executed.",
    "- Jeder ausgefuehrte Befehl steht in `commands.log`, Rohausgaben unter `raw/`.":
        "- Every executed command is in `commands.log`, raw outputs under `raw/`.",
    "- Eingesetzte Werkzeuge: %s": "- Tools used: %s",
    "\n### Einstufung\n": "\n### Classification\n",
    "Bedeutung": "Meaning",
    "Bereits klassisch unsicher/abgekuendigt (MD5, SHA-1-Signaturen, RC4, DES/3DES, DSA, RSA < 2048, DH < 2048).":
        "Already classically insecure/deprecated (MD5, SHA-1 signatures, RC4, DES/3DES, DSA, RSA < 2048, DH < 2048).",
    "Durch Shor-Algorithmus gebrochen: RSA, DH, ECDH/X25519, ECDSA, EdDSA.":
        "Broken by Shor's algorithm: RSA, DH, ECDH/X25519, ECDSA, EdDSA.",
    "Veraltet, nicht akut gebrochen (HMAC-SHA1, Blowfish, CAST5, ECB-Modus).":
        "Outdated, not acutely broken (HMAC-SHA1, Blowfish, CAST5, ECB mode).",
    "Klassisch + PQC kombiniert (z. B. X25519MLKEM768, mlkem768x25519-sha256, sntrup761x25519).":
        "Classical + PQC combined (e.g. X25519MLKEM768, mlkem768x25519-sha256, sntrup761x25519).",
    "Quantum-resistent: AES, ChaCha20, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS. Spalte CNSA 2.0 zeigt, ob "
    "zusaetzlich AES-256/SHA-384+/ML-KEM-1024/ML-DSA-87/LMS/XMSS erfuellt ist.":
        "Quantum-resistant: AES, ChaCha20, SHA-2/3, ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS. The CNSA 2.0 column shows "
        "whether AES-256/SHA-384+/ML-KEM-1024/ML-DSA-87/LMS/XMSS is also met.",
    "\n### Mathematische Basis (Spalte Basis)\n": "\n### Mathematical basis (column Basis)\n",
    "Einordnung (Stand 2026-12)": "Assessment (as of 2026-12)",
    "ML-KEM, ML-DSA (und Hybride damit). Theoretischer quasi-polynomieller Quantenangriff (Anthropic, 2026-11-30); "
    "fuer genormte Parameter laut CIRG derzeit weit von praktisch, kein klassischer Fortschritt. Weiter einsetzen, aber "
    "hoechste Stufe, Hybride mit anderer Basis und Krypto-Agilitaet.":
        "ML-KEM, ML-DSA (and hybrids with them). Theoretical quasi-polynomial quantum attack (Anthropic, 2026-11-30); "
        "according to CIRG currently far from practical for the standardised parameters, no classical progress. Keep "
        "using, but at the highest level, with hybrids of a different basis and crypto-agility.",
    "FN-DSA (Falcon), sNTRUP761. Strukturiertes Gitter; Uebertragbarkeit der Ergebnisse ungeklaert.":
        "FN-DSA (Falcon), sNTRUP761. Structured lattice; whether the results carry over is unclear.",
    "FrodoKEM. Laut CIRG/Peikert keine Fortschritte gegen unstrukturierte Gitter.":
        "FrodoKEM. According to CIRG/Peikert no progress against unstructured lattices.",
    "SLH-DSA, LMS, XMSS. Nur von der Hashfunktion abhaengig, von den Gitter-Ergebnissen nicht betroffen; erste Wahl "
    "fuer langlebige Signaturen, Firmware und Vertrauensanker (LMS/XMSS: CNSA 2.0).":
        "SLH-DSA, LMS, XMSS. Depend only on the hash function, not affected by the lattice results; first choice for "
        "long-lived signatures, firmware and trust anchors (LMS/XMSS: CNSA 2.0).",
    "HQC, Classic McEliece, BIKE. Andere mathematische Basis, nicht betroffen; HQC ist NISTs zweiter KEM "
    "(Norm in Arbeit).":
        "HQC, Classic McEliece, BIKE. Different mathematical basis, not affected; HQC is NIST's second KEM "
        "(standard in progress).",

    # ------------------------------------------------------------------ cli.py (console, --help)
    "\nFertig in %d s: %d Fundstellen, %d Verfahren, %d Bibliotheken":
        "\nDone in %d s: %d findings, %d algorithms, %d libraries",
    "  Prioritaeten: %s": "  Priorities: %s",
    "Erstellt ein Krypto-Inventar (CycloneDX-1.6-CBOM + Markdown-Report) eines Linux-Hosts und stuft jede Fundstelle "
    "hinsichtlich Quantensicherheit ein. Read-only.":
        "Creates a crypto inventory (CycloneDX 1.6 CBOM + Markdown report) of a Linux host and classifies every "
        "finding for quantum safety. Read-only.",
    "Ausgabeverzeichnis (Standard: ./pqc-inventory-<host>-<datum>)":
        "output directory (default: ./pqc-inventory-<host>-<date>)",
    "Kommagetrennt: %s (Standard: alle)": "comma-separated: %s (default: all)",
    "Module auslassen, z. B. --skip secrets,binaries": "modules to skip, e.g. --skip secrets,binaries",
    "Verzeichnisse fuer Schluessel/Zertifikate (kommagetrennt)": "directories for keys/certificates (comma-separated)",
    "Verzeichnisse fuer den Binary-Scan (kommagetrennt)": "directories for the binary scan (comma-separated)",
    "Verzeichnisse fuer den Secret-Scan (kommagetrennt)": "directories for the secret scan (comma-separated)",
    "Schluessel/Secrets im gesamten Dateisystem (/) suchen": "search keys/secrets in the whole file system (/)",
    "Binary-Scan nur Linkage, ohne Konstanten-Suche": "binary scan: linkage only, no constant search",
    "keine TLS/SSH-Handshakes gegen lokale Dienste": "no TLS/SSH handshakes against local services",
    "max. Dateigroesse fuer Schluessel/Secret-Suche (MB)": "max. file size for the key/secret search (MB)",
    "Sprache von report.md, CSV-Werten und Konsole (Standard: de; auto = aus LANGUAGE/LC_ALL/LC_MESSAGES/LANG, sonst "
    "en); CBOM und summary.json sind sprachneutral":
        "language of report.md, CSV values and console (default: de; auto = from LANGUAGE/LC_ALL/LC_MESSAGES/LANG, "
        "else en); CBOM and summary.json are language-neutral",
    "Sprache (--lang auto): %s": "Language (--lang auto): %s",
    "entpacktes Container-Image / Root-Dateisystem offline scannen (z. B. docker export | tar -x), ohne es "
    "auszufuehren; Pfade werden innerhalb von DIR aufgeloest (Standard: / = dieser Host)":
        "scan an unpacked container image / root file system offline (e.g. docker export | tar -x) without running "
        "it; paths are resolved inside DIR (default: / = this host)",
    "--root %s ist kein Verzeichnis": "--root %s is not a directory",
    "Scan-Ziel": "Scan target",
    "laufender Host": "running host",
    "entpacktes Image / Root-Dateisystem (offline, nicht ausgefuehrt)":
        "unpacked image / root file system (offline, not run)",

    # ------------------------------------------------------------------ findings.sarif (sarif.py)
    "Sonstiger Befund": "Other finding",
    "Migrationsprioritaet %s: %s": "Migration priority %s: %s",
    ". Empfehlung: %s": ". Recommendation: %s",
    "Einstufung, Prioritaet und Empfehlung je Verfahren stehen in report.md (Abschnitte 2 und 3) und in der CBOM.":
        "Classification, priority and recommendation per algorithm are in report.md (sections 2 and 3) and in the "
        "CBOM.",
    "Dateisystem des gescannten Hosts %s": "File system of the scanned host %s",
    "  Hinweis: findings.sarif enthaelt %d Ergebnisse; GitHub Code Scanning nimmt hoechstens %d je Lauf an (z. B. mit "
    "--skip binaries oder ohne Test-/Beispielmaterial filtern).":
        "  Note: findings.sarif has %d results; GitHub code scanning accepts at most %d per run (filter, e.g. with "
        "--skip binaries or without test/sample material).",

    # ------------------------------------------------------------------ report.html (html_report.py)
    "Krypto-Inventar (CBOM) – %s": "Crypto inventory (CBOM) – %s",
    "Inhalt": "Contents",
    "Alle Fundstellen": "All findings",
    "Jede Fundstelle des Scans (wie findings.csv); filtern nach Prioritaet oder Text, sortieren per Klick auf die "
    "Spaltenueberschrift.":
        "Every finding of the scan (as in findings.csv); filter by priority or text, sort by clicking a column "
        "heading.",
    "alle": "all",
    "Suche": "Search",
    "%s von %s Fundstellen angezeigt": "%s of %s findings shown",
    "Name": "Name",
    "Algorithmen": "Algorithms",
    "Begruendung": "Reason",
    "Erstellt von pqc-inventory %s. Maschinenlesbar: cbom.cdx.json (CycloneDX 1.6), findings.sarif (SARIF 2.1.0), "
    "findings.csv, summary.json.":
        "Created by pqc-inventory %s. Machine-readable: cbom.cdx.json (CycloneDX 1.6), findings.sarif (SARIF 2.1.0), "
        "findings.csv, summary.json.",
    # ------------------------------------------------------------------ fleet merge (merge.py, 0010)
    "# Krypto-Inventar der Flotte – %s": "# Fleet crypto inventory – %s",
    "Sortiert nach Prioritaet, dann nach der Zahl der betroffenen Hosts: eine Massnahme an einer Fundstelle, die auf vielen Hosts vorkommt, wirkt auf allen diesen Hosts.":
        "Sorted by priority, then by the number of affected hosts: one fix for a finding that occurs on many hosts takes effect on all of them.",
    "Erstellt mit pqc-inventory %s (merge). Maschinenlesbar: cbom.cdx.json (CycloneDX 1.6), summary.json.":
        "Created by pqc-inventory %s (merge). Machine-readable: cbom.cdx.json (CycloneDX 1.6), summary.json.",
    "Eingabe %s ist identisch mit %s und wurde nur einmal gezaehlt.":
        "Input %s is identical to %s and was counted once.",
    "%s ist eine zusammengefuehrte Flotten-CBOM und wurde uebersprungen.":
        "%s is a merged fleet CBOM and was skipped.",
    "Mehrere Scans mit dem Hostnamen %s (%s): wiederholte Scans eines Hosts oder geklonte Maschinen. Bei wiederholten Scans nur den neuesten angeben.":
        "Several scans with the host name %s (%s): repeated scans of one host or cloned machines. For repeated scans pass only the newest.",
    "Unterschiedliche pqc-inventory-Versionen (%s): Einstufungen koennen sich zwischen Hosts deshalb unterscheiden.":
        "Different pqc-inventory versions (%s): classifications can differ between hosts for that reason.",
    "Nicht alle Hosts wurden als root gescannt (ohne root: %s): dort koennen private Schluessel und Konfigurationen fehlen.":
        "Not every host was scanned as root (without root: %s): private keys and configurations may be missing there.",
    "Verfahren auf verschiedenen Hosts unterschiedlich eingestuft (%s): die schlechteste Einstufung gilt.":
        "Algorithms classified differently on different hosts (%s): the worst classification is used.",
    "%d Host(s), %d Fundstellen (%d auf allen Hosts zusammen), P1: %d":
        "%d host(s), %d findings (%d on all hosts together), P1: %d",
    "**%d P1-Fundstelle(n)** in der Flotte - Exit-Code 1.": "**%d P1 finding(s)** in the fleet - exit code 1.",
    "**Keine P1-Fundstelle** in der Flotte - Exit-Code 0.": "**No P1 finding** in the fleet - exit code 0.",
    "Hosts": "Hosts",
    "Prioritaeten der Flotte": "Fleet priorities",
    "Keine Fundstellen mit Prioritaet P1 bis P4.": "No findings with priority P1 to P4.",
    "Fuehrt fertige Scans mehrerer Hosts zu einer CBOM, einem Flotten-Report und summary.json zusammen, ohne etwas zu scannen. Exit-Code 0 = keine P1-Fundstelle, 1 = P1-Fundstellen, 2 = Fehler.":
        "Merges finished scans of several hosts into one CBOM, a fleet report and summary.json without scanning anything. Exit code 0 = no P1 finding, 1 = P1 findings, 2 = error.",
    "Scan-Ausgabeverzeichnis, cbom.cdx.json eines Scans oder Verzeichnis mit Scan-Unterverzeichnissen":
        "scan output directory, cbom.cdx.json of a scan or directory with scan subdirectories",
    "Ausgabeverzeichnis (Standard: ./pqc-inventory-fleet-<datum>)":
        "output directory (default: ./pqc-inventory-fleet-<date>)",
    "Name der Flotte in CBOM und Report (Standard: fleet)":
        "name of the fleet in CBOM and report (default: fleet)",
    "Sprache von report.md (Standard: de; auto = aus der Umgebung, sonst en); CBOM und summary.json sind "
    "sprachneutral":
        "language of report.md (default: de; auto = from the environment, else en); CBOM and summary.json are "
        "language-neutral",
    "Fundstellen (eindeutig)": "Findings (unique)",
    "Fundstellen auf allen Hosts zusammen": "Findings on all hosts together",
    "Hosts mit P1-Fundstellen": "Hosts with P1 findings",
    "Bibliotheken (je Version)": "Libraries (per version)",
    "Einschraenkungen": "Limitations",
    "Quelle": "Source",
    "Ort": "Location",
    "Version": "Version",
    "PQC-faehig": "PQC capable",
    "Scan-Zeitpunkt": "Scan time",
    "Als root gescannt": "Scanned as root",
    "Verfahren in Verwendung": "Algorithms in use",
    "Verzeichnis nicht lesbar: %s (%s)": "Directory not readable: %s (%s)",
    "Eingaben konnten nicht zusammengefuehrt werden (%s); bitte die Eingabe-CBOMs pruefen":
        "The inputs could not be merged (%s); please check the input CBOMs",
    "Verfahren insgesamt (inkl. nur von Bibliotheken angeboten)": "Algorithms in total (incl. only offered by libraries)",
    "Verfahren in Verwendung (Schluessel, Zertifikate, Protokolle, Binaries, Konfigurationen)":
        "Algorithms in use (keys, certificates, protocols, binaries, configurations)",
    "Nur von Bibliotheken angebotene Verfahren": "Algorithms only offered by libraries",
    "Das Ausgabeverzeichnis %s ist zugleich das Verzeichnis mit den Scan-Unterverzeichnissen; eine Flotten-CBOM dort wuerde spaetere Laeufe stoeren. Unterverzeichnis oder anderes Verzeichnis mit -o waehlen":
        "The output directory %s is also the directory with the scan subdirectories; a fleet CBOM there would disturb later runs. Choose a subdirectory or another directory with -o",
    "Bibliotheken in der Flotte": "Libraries in the fleet",
    "Datei oder Verzeichnis nicht gefunden: %s": "File or directory not found: %s",
    "Keine Scans in %s (weder cbom.cdx.json noch Unterverzeichnisse mit cbom.cdx.json)":
        "No scans in %s (neither cbom.cdx.json nor subdirectories with cbom.cdx.json)",
    "Keine gueltige JSON-Datei: %s (%s)": "Not a valid JSON file: %s (%s)",
    "Keine CycloneDX-BOM: %s": "Not a CycloneDX BOM: %s",
    "Unerwarteter Aufbau der CBOM %s: Feld %s": "Unexpected structure of CBOM %s: field %s",
    "Keine CBOM von pqc-inventory (metadata.tools nennt pqc-inventory nicht): %s":
        "Not a pqc-inventory CBOM (metadata.tools does not name pqc-inventory): %s",
    "%s ist bereits eine zusammengefuehrte Flotten-CBOM; bitte die einzelnen Scans angeben":
        "%s is already a merged fleet CBOM; pass the individual scans",
    "Das Ausgabeverzeichnis %s enthaelt die Eingabe %s und wuerde sie ueberschreiben; anderes Verzeichnis mit -o waehlen":
        "The output directory %s contains the input %s and would overwrite it; choose another directory with -o",
    # ------------------------------------------------------------------ ssh runner (sshrun.py, 0016)
    "%d Host(s), %d parallel, Ausgabe nach %s":
        "%d host(s), %d in parallel, output to %s",
    "Gesammelt: %d, davon mit P1: %d, uebersprungen: %d, fehlgeschlagen: %d":
        "Collected: %d, with P1: %d, skipped: %d, failed: %d",
    "Fuehrt den read-only Scan per SSH auf mehreren Hosts aus (ssh-Konfiguration, Agent und known_hosts des Bedieners, BatchMode, nichts wird installiert) und legt jede Ausgabe als DIR/<host>/ ab, das Layout von pqc-inventory merge. Optionen nach -- gehen an jeden Scan. Exit-Code 0 = alles gesammelt, 1 = P1-Fundstellen, 2 = Aufruffehler, 3 = Host fehlgeschlagen.":
        "Runs the read-only scan over SSH on several hosts (the operator's ssh configuration, agent and known_hosts, BatchMode, nothing is installed) and stores each output as DIR/<host>/, the layout of pqc-inventory merge. Options after -- go to every scan. Exit code 0 = everything collected, 1 = P1 findings, 2 = usage error, 3 = host failed.",
    "SSH-Ziel wie bei ssh (host, user@host, Alias aus ~/.ssh/config); NAME=ZIEL legt den Verzeichnisnamen fest":
        "SSH destination as for ssh (host, user@host, alias from ~/.ssh/config); NAME=DEST sets the directory name",
    "Datei mit einem SSH-Ziel je Zeile (# Kommentare, Leerzeilen ignoriert)":
        "file with one SSH destination per line (# comments and blank lines ignored)",
    "Ausgabeverzeichnis (Standard: ./pqc-inventory-ssh-<datum>)":
        "output directory (default: ./pqc-inventory-ssh-<date>)",
    "Hosts parallel (Standard: 4)":
        "hosts in parallel (default: 4)",
    "Scan auf dem Zielhost mit sudo -n als root ausfuehren (ohne Passwortabfrage)":
        "run the scan on the target as root with sudo -n (no password prompt)",
    "Python-Interpreter auf dem Zielhost (Standard: python3, mindestens 3.8)":
        "Python interpreter on the target (default: python3, at least 3.8)",
    "Zeitlimit je Host in Sekunden (Standard: 3600)":
        "time limit per host in seconds (default: 3600)",
    "max. Groesse der Ausgabe je Host (Standard: 512)":
        "max. size of the output per host (default: 512)",
    "SSH-Client (Standard: ssh)":
        "SSH client (default: ssh)",
    "ssh-Konfigurationsdatei (wie ssh -F)":
        "ssh configuration file (like ssh -F)",
    "Hosts mit vorhandenem Ergebnis in DIR erneut scannen (Standard: ueberspringen)":
        "scan hosts that already have a result in DIR again (default: skip them)",
    "danach alle Scans in DIR mit pqc-inventory merge nach DIR/_fleet zusammenfuehren":
        "afterwards merge all scans in DIR into DIR/_fleet with pqc-inventory merge",
    "Name der Flotte fuer --merge (Standard: fleet)":
        "name of the fleet for --merge (default: fleet)",
    "Sprache von Konsole und Reports (Standard: de)":
        "language of console and reports (default: de)",
    "Ungueltiges SSH-Ziel: %s (darf nicht mit - beginnen und keine Leer- oder Steuerzeichen enthalten)":
        "Invalid SSH destination: %s (must not start with - or contain whitespace or control characters)",
    "Aus dem SSH-Ziel %s ergibt sich kein gueltiger Verzeichnisname (%s); NAME=ZIEL angeben":
        "The SSH destination %s gives no valid directory name (%s); pass NAME=DEST",
    "Kein Host angegeben (HOST oder --hosts FILE)":
        "No host given (HOST or --hosts FILE)",
    "Nach -- sind nur Scan-Optionen erlaubt, kein Unterbefehl (%s)":
        "Only scan options are allowed after --, no subcommand (%s)",
    "-o/--out ist nach -- nicht erlaubt: das Ausgabeverzeichnis bestimmt pqc-inventory ssh (-o)":
        "-o/--out is not allowed after --: pqc-inventory ssh sets the output directory (-o)",
    "uebersprungen":
        "skipped",
    "FEHLER":
        "FAILED",
    "Host-Datei nicht lesbar: %s (%s)":
        "Host file not readable: %s (%s)",
    "Zwei SSH-Ziele ergeben denselben Verzeichnisnamen %s (%s, %s); NAME=ZIEL angeben":
        "Two SSH destinations give the same directory name %s (%s, %s); pass NAME=DEST",
    "Ungueltige Scan-Optionen nach --: %s":
        "Invalid scan options after --: %s",
    "-j, --timeout und --max-output-mb muessen mindestens 1 sein":
        "-j, --timeout and --max-output-mb must be at least 1",
    "SSH-Client %s nicht gefunden (OpenSSH-Client installieren oder --ssh angeben)":
        "SSH client %s not found (install the OpenSSH client or pass --ssh)",
    "Zusammenfuehren nach %s":
        "Merging into %s",
    "Kein Host gesammelt, nichts zusammenzufuehren":
        "No host collected, nothing to merge",
    "mktemp -d fehlgeschlagen (kein beschreibbares Temp-Verzeichnis)":
        "mktemp -d failed (no writable temporary directory)",
    "Uebertragung von pqc-inventory zum Zielhost fehlgeschlagen":
        "Transfer of pqc-inventory to the target failed",
    "Python >= 3.8 nicht gefunden (%s)":
        "Python >= 3.8 not found (%s)",
    "Der Scan hat keine cbom.cdx.json erzeugt":
        "The scan produced no cbom.cdx.json",
    "tar auf dem Zielhost fehlgeschlagen":
        "tar failed on the target",
    "SSH-Verbindung fehlgeschlagen":
        "SSH connection failed",
    "Befehl auf dem Zielhost endete mit Exit-Code %d":
        "Command on the target ended with exit code %d",
    "Zeitlimit von %d s ueberschritten, Verbindung beendet":
        "Time limit of %d s exceeded, connection closed",
    "Ausgabe groesser als %d MB, Uebertragung abgebrochen":
        "Output larger than %d MB, transfer stopped",
    "Ungueltige Ausgabe vom Zielhost: %s":
        "Invalid output from the target: %s",
    "Ausgabe vom Zielhost enthaelt keine cbom.cdx.json":
        "Output from the target contains no cbom.cdx.json",
    "%s existiert, enthaelt aber keinen Scan; entfernen oder --rescan angeben":
        "%s exists but holds no scan; remove it or pass --rescan",
    "Lokaler Fehler: %s":
        "Local error: %s",
    "Abgebrochen":
        "Aborted",
}


def _template_rx(msgid):
    parts = re.split(r"(%s|%d)", msgid)
    rx = "".join("(.*?)" if p == "%s" else r"(\d+)" if p == "%d" else re.escape(p) for p in parts)
    return re.compile(r"\A" + rx + r"\Z", re.S)


class Translator:
    """Translate German message ids into ``lang``. ``de`` is the identity (source language)."""

    _cache = {}

    def __init__(self, lang=DEFAULT_LANG):
        if lang not in LANGS:
            raise ValueError("unsupported language: %r (supported: %s)" % (lang, ", ".join(LANGS)))
        self.lang = lang
        self.catalog = EN if lang == "en" else {}            # texts from scanners/classifier (text())
        self.ui = dict(UI, **EN) if lang == "en" else {}      # own fixed texts (__call__)
        self.missing = set()        # own message ids (``__call__``) without translation, for tests
        if lang not in Translator._cache:
            tpl = [(k, _template_rx(k)) for k in self.catalog if "%s" in k or "%d" in k]
            Translator._cache[lang] = sorted(tpl, key=lambda kv: -len(re.sub(r"%[sd]", "", kv[0])))
        self.templates = Translator._cache[lang]

    @property
    def identity(self):
        return self.lang == "de"

    def __call__(self, msgid, *args):
        """Translate a fixed text owned by the caller; ``args`` fill its %s/%d placeholders."""
        s = msgid
        if not self.identity:
            if msgid in self.ui:
                s = self.ui[msgid]
            elif msgid not in NEUTRAL:
                self.missing.add(msgid)
        return s % args if args else s

    def text(self, s):
        """Translate text produced elsewhere (scanner, classifier); unknown text is returned unchanged."""
        if self.identity or not isinstance(s, str) or not s:
            return s
        out = self._lookup(s, 0)
        return s if out is None else out

    def _lookup(self, s, depth):
        """Exact id, then compound text whose pieces all translate, then template. ``None`` if nothing fits.

        A compound text is only translated when *every* piece is a known message id (or neutral), so host values
        that merely contain a short German word ("CN=x, ja") are never partly rewritten. Values captured by a
        template (paths, names, exception text) pass through unchanged, except for templates in ``ARG_IDS``
        whose argument is itself a message id.
        """
        if s in self.catalog:
            return self.catalog[s]
        if s in NEUTRAL:
            return s
        if depth > 4:
            return None
        for sep in SEPARATORS:
            if sep in s:
                done = [self._lookup(p, depth + 1) for p in s.split(sep)]
                if all(d is not None for d in done):
                    return sep.join(done)
        for msgid, rx in self.templates:
            m = rx.match(s)
            if m:
                args = list(m.groups())
                if msgid in ARG_IDS:
                    args = [a if a is not None else g for a, g in zip((self._lookup(g, depth + 1) for g in args), args)]
                return self._fill(self.catalog[msgid], args)
        return None

    @staticmethod
    def _fill(template, args):
        it = iter(args)
        return re.sub(r"%[sd]", lambda m: str(next(it)), template)

    def join(self, items, sep="; "):
        return sep.join(self.text(x) for x in items or [])


def _language_part(value):
    """'de_AT.UTF-8@euro' -> 'de'; 'C.UTF-8' -> 'c'."""
    return re.split(r"[_.@]", (value or "").strip(), maxsplit=1)[0].lower()


def resolve_lang(lang, environ=None):
    """Resolve ``--lang auto`` from the environment (gettext order); other values are returned unchanged.

    Effective locale = first non-empty of LC_ALL, LC_MESSAGES, LANG. Unset, C or POSIX -> English and LANGUAGE is
    ignored (as gettext does). Otherwise the first supported entry of LANGUAGE, then the locale's language, else
    English. The default (``de``) never reads the environment (invariant 3, deterministic output).
    """
    if lang != AUTO:
        return lang
    env = os.environ if environ is None else environ
    locale = next((env.get(k) for k in ("LC_ALL", "LC_MESSAGES", "LANG") if env.get(k)), "")
    base = _language_part(locale)
    if base in ("", "c", "posix"):
        return AUTO_FALLBACK
    for item in (env.get("LANGUAGE") or "").split(":"):
        if _language_part(item) in LANGS:
            return _language_part(item)
    return base if base in LANGS else AUTO_FALLBACK
