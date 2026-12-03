#!/bin/sh
# 0009: service configuration fixtures for the distribution E2E container (POSIX sh).
# Only configuration files are written (no services are installed or started); keys are fixed
# throwaway test values that check_scan.py searches for in the output (they must never appear).
set -eu
R=${1:-}   # optional root prefix (local testing); the container uses /
mkdir -p "$R"/etc/postgresql/16/main "$R"/var/lib/bind "$R"/etc/kubernetes/manifests "$R"/etc/kubernetes/enc "$R"/etc/krb5kdc

cat > "$R"/etc/postgresql/16/main/postgresql.conf <<'X'
ssl = on
listen_addresses = '*'
password_encryption = md5
X
printf 'local all postgres peer\nhost all all 0.0.0.0/0 md5\n' > "$R"/etc/postgresql/16/main/pg_hba.conf

cat > "$R"/etc/my.cnf <<'X'
[client]
password = E2eMyCnfClientPw0009
[mysqld]
bind-address = 0.0.0.0
tls_kex = X25519MLKEM768:secp256r1
X

printf 'e2e.example. 3600 IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==\n' \
  > "$R"'/var/lib/bind/Ke2e.example.+013+12345.key'
printf 'Private-key-format: v1.3\nPrivateKey: E2eDnssecPrivate0009\n' > "$R"'/var/lib/bind/Ke2e.example.+013+12345.private'
chmod 0600 "$R"'/var/lib/bind/Ke2e.example.+013+12345.private'

cat > "$R"/etc/kubernetes/manifests/kube-apiserver.yaml <<'X'
apiVersion: v1
kind: Pod
spec:
  containers:
  - command:
    - kube-apiserver
    - --tls-min-version=VersionTLS12
    - --encryption-provider-config=/etc/kubernetes/enc/enc.yaml
    image: registry.k8s.io/kube-apiserver:v1.33.2
    name: kube-apiserver
X
cat > "$R"/etc/kubernetes/enc/enc.yaml <<'X'
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
    providers:
      - aescbc:
          keys:
            - name: key1
              secret: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
      - identity: {}
X
chmod 0600 "$R"/etc/kubernetes/enc/enc.yaml

cat > "$R"/etc/krb5kdc/kdc.conf <<'X'
[realms]
 E2E.EXAMPLE = {
  supported_enctypes = aes256-cts-hmac-sha1-96:normal arcfour-hmac:normal
 }
X
