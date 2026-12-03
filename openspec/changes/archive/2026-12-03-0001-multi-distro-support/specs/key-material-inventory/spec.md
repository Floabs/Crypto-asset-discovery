## ADDED Requirements

### Requirement: Recognise repository-signing keyrings
Keys with which the package manager verifies repositories SHALL be attributed to that package manager and treated as trust anchors whose migration lies with the distribution, on every supported family.

#### Scenario: RPM repository key
- GIVEN an RSA public key in /etc/pki/rpm-gpg/
- WHEN the keys module runs
- THEN it is attributed to RPM and prioritised P4 as a distribution trust anchor

#### Scenario: Alpine repository key
- GIVEN an RSA public key in /etc/apk/keys/
- WHEN the keys module runs
- THEN it is attributed to apk and prioritised P4 as a distribution trust anchor
