# secret-detection Specification

## Purpose

Finds plain-text credentials that undermine any cryptography on the host, while never revealing them.

## Requirements

### Requirement: Detect credentials
The scanner SHALL detect cloud and SaaS tokens, JWTs, credentials in URLs, password assignments in configuration-like files and WireGuard private keys with its built-in rules, and additionally with gitleaks when installed, reporting each file line at most once; a built-in rule that recognises a token format SHALL replace a guess of gitleaks on the same line. All matches of one rule in one file SHALL form one finding that carries the number of matches and their lines.

#### Scenario: AWS key
- GIVEN /opt/app/.env contains an AWS access key id
- WHEN the secrets module runs
- THEN a finding "AWS Access Key" with file and line is reported

#### Scenario: gitleaks installed
- GIVEN gitleaks is installed and /opt/app/.env contains DB_PASSWORD=<real value>
- WHEN the secrets module runs with the default tool selection
- THEN the password assignment is reported once, even though gitleaks has no rule for it

#### Scenario: Many matches in one file
- GIVEN a configuration file with 60 password assignments
- WHEN the secrets module runs
- THEN one finding with count 60 and the matching lines is reported

### Requirement: Always redact
Secret findings MUST be redacted: at most the first four characters and the length may appear.

#### Scenario: Redaction
- WHEN a 40-character token is found
- THEN the output shows its first four characters and "(40 Zeichen)" only

### Requirement: Limit generic rules to configuration files
Generic password and URL-credential rules SHALL apply only to configuration-like files outside source, test, vendor and documentation trees, and SHALL ignore placeholders.

#### Scenario: Source file
- GIVEN a Python file containing password = "example"
- WHEN the secrets module runs
- THEN no finding is reported

### Requirement: Same file filter for gitleaks and built-in rules
Findings of gitleaks SHALL pass the same file filter as the built-in rules (binary and archive extensions, package and build caches including the download caches of Go, Cargo, rustup, npm, Maven, Gradle, pnpm, Yarn and NuGet) and SHALL be classified as test/sample material by the same path rule, so the choice of tool does not change the priority of a file. The report SHALL name the caches that were left out.

#### Scenario: Test file found by gitleaks
- GIVEN gitleaks reports an AWS key in /home/alice/project/tests/test_secrets.py
- WHEN the findings are prioritised
- THEN the finding is P4 "secret in a test/sample file", as with the built-in rules

#### Scenario: Bytecode cache
- GIVEN gitleaks reports a match in a __pycache__/*.pyc file
- WHEN the secrets module runs
- THEN no finding is reported for that file

#### Scenario: Go module cache
- GIVEN gitleaks reports a match in /home/alice/go/pkg/mod/github.com/x/y@v1.2.3/a.go
- WHEN the secrets module runs
- THEN no finding is reported for that file and a note names /home/alice/go/pkg/mod

#### Scenario: Credentials next to a cache
- GIVEN gitleaks reports a match in /home/alice/.cargo/credentials.toml
- WHEN the secrets module runs
- THEN the finding is reported

### Requirement: Confidence of generic rules
A match of a rule that only guesses from a name next to a random-looking value SHALL be marked as a possible secret when the file is neither a configuration, settings or shell start-up file nor below /etc, and as an identifier when the file is a CycloneDX or SPDX document. Matches of rules that recognise a token format SHALL NOT be downgraded by the kind of file.

#### Scenario: Algorithm listing
- GIVEN gitleaks reports generic-api-key in a world-readable /home/alice/listing.txt
- WHEN the findings are prioritised
- THEN the finding is P3 "possible secret"

#### Scenario: Token in an SBOM
- GIVEN gitleaks reports a GitHub token and a generic-api-key in a world-readable CycloneDX file
- WHEN the findings are prioritised
- THEN the token is P2 and the generic match is P4

### Requirement: gitleaks failures are explained
When gitleaks returns no readable result for a directory, the scanner SHALL record a note with the directory and the reason and SHALL continue. When gitleaks reports an error but wrote a result, the scanner SHALL use it and note that it may be incomplete.

#### Scenario: Unknown option
- GIVEN a gitleaks version that rejects the command line
- WHEN the secrets module runs
- THEN a note names the directory, the exit code and the error line
