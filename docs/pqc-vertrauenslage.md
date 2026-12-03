# PQC-Vertrauenslage: Gitter-Ergebnisse 2026-11 und NSA-Empfehlung 2026-12

Stand: 2026-12-03. Diese Seite begründet, wie pqc-inventory PQC-Verfahren seit Version 0.2 einstuft. Sie wird
aktualisiert, sobald sich die Lage ändert (neue Kryptoanalyse, NIST/NSA/BSI-Vorgaben).

## Was ist passiert?

**30.11.2026 – Anthropic, Quantenangriff auf Modul-Gitter.** Anthropic hat mehrere Arbeiten (mit Lean-4-Formalisierung)
veröffentlicht, die einen Quantenalgorithmus mit **quasi-polynomieller Laufzeit** für bestimmte strukturierte
Gitterprobleme beschreiben (Ring-/Modul-LWE, Modul-SIS, Approximationen von SVP/CVP). Damit sind die
mathematischen Grundlagen von **ML-KEM (FIPS 203)** und **ML-DSA (FIPS 204)** *asymptotisch* betroffen.

- **Kein klassischer Fortschritt**: Gegen strukturierte oder unstrukturierte Gitter gibt es keinen schnelleren
  klassischen Angriff. Begleitarbeiten stärken sogar die Härte unstrukturierter Gitter (z. B. FrodoKEM).
- **Praxis**: Laut dem Expertengremium CIRG braucht der Angriff gegen die genormten Parameter derzeit *wesentlich mehr*
  Rechenaufwand als die bisher besten Angriffe, die selbst schon weit außer Reichweite liegen („galactic“). Der
  Gewinn wächst mit dem Ringgrad n; ML-KEM/ML-DSA halten n = 256 fest und skalieren über den Modulrang k.
- **Erwartung**: CIRG rechnet mit Verbesserungen des Angriffs; ob diese die Normparameter erreichen, ist offen.
- **Nicht betroffen**: hashbasierte Signaturen (SLH-DSA, LMS, XMSS), codebasierte Verfahren (HQC, Classic McEliece),
  unstrukturierte Gitter (FrodoKEM). RSA/ECC bleiben unabhängig davon durch Shor gebrochen.
- **Ungeklärt**: NTRU-basierte Verfahren (FN-DSA/Falcon, sNTRUP761). Die Arbeiten behandeln auch Teilprobleme auf
  NTRU-Gittern; eine Aussage über Falcon gibt es bisher nicht.

**CIRG-Empfehlungen**: Migration *nicht* verzögern (heutige RSA/ECC-Systeme fallen mit weit weniger Quantenressourcen);
jeweils **höchste Sicherheitsstufe** wählen; **Hybride mit unterschiedlicher mathematischer Basis**;
**Krypto-Agilität**; mehr Verfahren mit diverser Basis standardisieren.

**02.12.2026 – NSA „Immediate Actions to Push Toward Post-Quantum“.** Die NSA empfiehlt Betreibern von National
Security Systems, die Umstellung auf PQC/CNSA 2.0 **sofort zu beschleunigen**. Erster Schritt: **Krypto-Inventar**
(TLS, IPsec, SSH, PKI, Code-Signatur …). Weitere Punkte laut Berichterstattung: TLS 1.3 mit PQ-Einstellungen,
PQC-fähige CAs/Vertrauensanker, Neu-Signatur von Software/Firmware, Hersteller-Updates, Plan für nicht migrierbare
Systeme. Algorithmen unverändert CNSA 2.0: ML-KEM-1024, ML-DSA-87, LMS/XMSS (Firmware/Software), AES-256, SHA-384/512.
Die Pressemitteilung verweist auf nicht näher benannte, verantwortungsvoll offengelegte Entdeckungen; einen Bezug zu
den Gitterarbeiten bestätigt die US-Regierung nicht. Keine neuen Fristen (ab 2027 CNSA 2.0 bei Neubeschaffung).
Hinweis: Das Advisory-PDF selbst war bei Erstellung nicht abrufbar; die Punkte stammen aus Sekundärquellen.

## Was pqc-inventory daraus macht

| Bereich | Verhalten |
|---|---|
| Status | **unverändert**: ML-KEM/ML-DSA bleiben 🟢 quantum-resistent, Hybride 🟢 PQ-Hybrid. Es gibt keinen praktischen Angriff, und die Migration weg von RSA/ECC bleibt das dringendste Thema. |
| Neue Eigenschaft *Basis* | `lattice-module`, `lattice-ntru`, `lattice-unstructured`, `hash`, `code`, `classical`, `symmetric` (CBOM `pqc:math_basis`, Fundstelle `pqc:pq_basis`, CSV `pq_basis`, Report-Spalte *Basis*) |
| Hinweis | strukturierte Gitterverfahren und Hybride damit tragen `pqc:advisory` mit Einordnung und Empfehlung; hash-/codebasierte einen positiven Hinweis |
| Priorität | reine strukturierte Gitter-PQC unter NIST-Level 5 (ML-KEM-512/768, ML-DSA-44/65, Falcon) → **P4** „Reserve: höchste Stufe/Krypto-Agilität“; Zertifikate im CA-Store oder gültig über 2035 mit rein gitterbasierter Signatur → **P4** „hashbasierte Alternative/Hybrid prüfen“. Höhere Prioritäten bleiben unverändert. |
| Empfehlungen | KEM: ML-KEM-1024 bevorzugt, Hybride, krypto-agil. Signatur: ML-DSA-87, für langlebige Signaturen/Vertrauensanker SLH-DSA, für Firmware LMS/XMSS. |
| CNSA 2.0 | Korrektur: SLH-DSA, FN-DSA, HQC, FrodoKEM, Classic McEliece, NTRU sind **nicht** Teil von CNSA 2.0 (0.1.0 hatte sie fälschlich als konform markiert). LMS/XMSS sind konform. |
| Report | Abschnitt 1 „PQC-Vertrauenslage“ zählt Fundstellen je Basis; Abschnitt 10 erklärt die Basen. |
| Bibliotheken | „PQC“ = mindestens ein gitter-, hash- oder codebasiertes Verfahren (vorher nur ML-KEM/ML-DSA/SLH-DSA/Hybride). |

Die Einstufung bleibt deterministisch und offline; die Lage ist im Code als feste Regel hinterlegt
(`pqcinv/classify.py`, `ADV_*`, `BASIS_DE`).

## Quellen

- CIRG: Initial Assessment, 30.11.2026 – <https://cirg.org/statements/1/>
- The Quantum Insider, 30.11.2026 – <https://thequantuminsider.com/2026/11/30/anthropic-finds-theoretical-quantum-attack-on-math-behind-u-s-security-standards/>
- Quantum Computing Report, 01.12.2026 – <https://quantumcomputingreport.com/anthropic-publishes-ai-discovered-quasi-polynomial-quantum-algorithm-for-structured-lattices/amp/>
- Techzine, 01.12.2026 – <https://www.techzine.eu/news/security/146175/anthropic-cracks-the-math-behind-pqc-but-practical-security-remains-intact/>
- CSO Online, 01.12.2026 – <https://www.csoonline.com/article/4255093/anthropics-ai-driven-cryptography-breakthrough-puts-enterprise-crypto-agility-to-the-test.html>
- The Quantum Insider, 02.12.2026 (NSA) – <https://thequantuminsider.com/2026/12/02/nsa-faster-post-quantum-cryptography-migration/>
- Quantum Computing Report (NSA) – <https://quantumcomputingreport.com/nsa-advises-immediate-acceleration-of-post-quantum-cryptography-transition-ahead-of-2027-cnsa-2-0-procurement-mandate/>
- PQC Handbook (NSA) – <https://pqchandbook.com/news/2026/nsa-immediate-actions/>
- CSA Research Note (NSA) – <https://labs.cloudsecurityalliance.org/research/csa-research-note-nsa-immediate-pqc-directive-private-disclo/>
- NSA-Advisory (PDF, Primärquelle) – <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>
- NIST FIPS 203/204/205, SP 800-208; NSA CNSA 2.0
