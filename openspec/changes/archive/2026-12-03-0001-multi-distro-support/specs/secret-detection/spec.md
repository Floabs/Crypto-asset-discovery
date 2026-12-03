## MODIFIED Requirements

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
