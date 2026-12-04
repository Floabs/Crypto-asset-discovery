## ADDED Requirements

### Requirement: Same file filter for gitleaks and built-in rules
Findings of gitleaks SHALL pass the same file filter as the built-in rules (binary and archive extensions, package and build caches) and SHALL be classified as test/sample material by the same path rule, so the choice of tool does not change the priority of a file.

#### Scenario: Test file found by gitleaks
- GIVEN gitleaks reports an AWS key in /home/alice/project/tests/test_secrets.py
- WHEN the findings are prioritised
- THEN the finding is P4 "secret in a test/sample file", as with the built-in rules

#### Scenario: Bytecode cache
- GIVEN gitleaks reports a match in a __pycache__/*.pyc file
- WHEN the secrets module runs
- THEN no finding is reported for that file
