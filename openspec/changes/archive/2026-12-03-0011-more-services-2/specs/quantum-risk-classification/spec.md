## ADDED Requirements

### Requirement: Password storage schemes
The classifier SHALL classify password storage schemes in brace notation as used by OpenLDAP and Dovecot: {CLEARTEXT} and {PLAIN} as broken cleartext storage; {SHA}, {SSHA}, {MD5} and {SMD5} as broken (single fast hash); {SHA256}, {SSHA256}, {SHA512}, {SSHA512} and their 384-bit forms as legacy; BLF-CRYPT as bcrypt (safe). Crypt-style schemes ({SHA512-CRYPT}, {ARGON2ID}, {PBKDF2}) SHALL keep their existing classification, and hash names without braces SHALL keep their digest meaning.

#### Scenario: Salted SHA-1
- WHEN {SSHA} is classified
- THEN the status is broken

#### Scenario: Fast SHA-2 password hash
- WHEN {SSHA512} is classified
- THEN the status is legacy

#### Scenario: Digest name unchanged
- WHEN SHA256 is classified
- THEN the status is safe
