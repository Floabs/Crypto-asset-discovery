#!/bin/sh
# Starts an sshd on 127.0.0.1:2222 inside a distribution container for the 0016 ssh runner test (POSIX sh).
#   - installs the OpenSSH server with the container's package manager
#   - throwaway host and client keys under /tmp/e2e-ssh (never committed, removed with the container)
#   - login as root and as the unprivileged user pqcscan, public key only
#   - writes /tmp/e2e-ssh/ssh_config: hosts e2e-* -> 127.0.0.1:2222, e2e-down -> port 1 (unreachable)
set -eu
E=/tmp/e2e-ssh
if command -v apt-get >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssh-server >/dev/null
elif command -v dnf >/dev/null 2>&1; then dnf install -y -q openssh-server >/dev/null
elif command -v yum >/dev/null 2>&1; then yum install -y -q openssh-server >/dev/null
elif command -v zypper >/dev/null 2>&1; then zypper --non-interactive --quiet install --no-recommends openssh-server >/dev/null
elif command -v pacman >/dev/null 2>&1; then pacman -S --noconfirm --needed --quiet openssh >/dev/null
elif command -v apk >/dev/null 2>&1; then apk add --no-cache --quiet openssh-server >/dev/null
fi
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
[ -x "$SSHD" ] || { echo "FAIL: sshd not installed"; exit 1; }

rm -rf "$E"; mkdir -p "$E" /etc/pqcinv-e2e-ssh /run/sshd /var/empty; chmod 0700 "$E"
ssh-keygen -q -t ed25519 -N "" -C e2e-host -f "$E/host_key"
ssh-keygen -q -t ed25519 -N "" -C e2e-client -f "$E/id"
cp "$E/id.pub" /etc/pqcinv-e2e-ssh/authorized_keys
chmod 0755 /etc/pqcinv-e2e-ssh; chmod 0644 /etc/pqcinv-e2e-ssh/authorized_keys

# unprivileged login user, written directly (useradd/adduser differ between families); '*' = no password, not locked
if ! grep -q '^pqcscan:' /etc/passwd; then
  echo 'pqcscan:x:2001:2001:pqc e2e:/home/pqcscan:/bin/sh' >> /etc/passwd
  echo 'pqcscan:x:2001:' >> /etc/group
  echo 'pqcscan:*:19000:0:99999:7:::' >> /etc/shadow
  mkdir -p /home/pqcscan; chown 2001:2001 /home/pqcscan
fi
# sshd without PAM refuses locked accounts ('!' in /etc/shadow); some images lock root
sed -i 's/^root:![^:]*:/root:*:/' /etc/shadow

cat > "$E/sshd_config" <<CFG
Port 2222
ListenAddress 127.0.0.1
HostKey $E/host_key
PidFile $E/sshd.pid
AuthorizedKeysFile /etc/pqcinv-e2e-ssh/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
StrictModes no
CFG
"$SSHD" -t -f "$E/sshd_config"
"$SSHD" -f "$E/sshd_config" -E "$E/sshd.log"

printf '[127.0.0.1]:2222 %s\n' "$(cut -d' ' -f1,2 "$E/host_key.pub")" > "$E/known_hosts"
cat > "$E/ssh_config" <<CFG
Host e2e-down
  HostName 127.0.0.1
  Port 1
Host e2e-*
  HostName 127.0.0.1
  Port 2222
  IdentityFile $E/id
  IdentitiesOnly yes
  UserKnownHostsFile $E/known_hosts
  StrictHostKeyChecking yes
CFG
i=0
until ssh -F "$E/ssh_config" -o BatchMode=yes root@e2e-probe true 2>/dev/null; do
  i=$((i + 1)); [ $i -lt 50 ] || { echo "FAIL: sshd not reachable"; cat "$E/sshd.log"; exit 1; }; sleep 0.2
done
ssh -F "$E/ssh_config" -o BatchMode=yes pqcscan@e2e-probe true || { echo "FAIL: pqcscan login"; cat "$E/sshd.log"; exit 1; }
echo "sshd on 127.0.0.1:2222 ready ($(ssh -V 2>&1))"
