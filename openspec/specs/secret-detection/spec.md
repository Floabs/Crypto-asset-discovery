# secret-detection Specification

## Purpose

Finds plain-text credentials that undermine any cryptography on the host, while never revealing them.

## Requirements

### Requirement: Detect credentials
The scanner SHALL detect cloud and SaaS tokens, JWTs, credentials in URLs, password assignments in configuration-like files and WireGuard private keys with its built-in rules, and additionally with gitleaks when installed, reporting each file line at most once.

#### Scenario: AWS key
- GIVEN /opt/app/.env contains an AWS access key id
- WHEN the secrets module runs
- THEN a finding "AWS Access Key" with file and line is reported

#### Scenario: gitleaks installed
- GIVEN gitleaks is installed and /opt/app/.env contains DB_PASSWORD=<real value>
- WHEN the secrets module runs with the default tool selection
- THEN the password assignment is reported once, even though gitleaks has no rule for it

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
