#!/bin/bash
# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
set -e

if [ -n "${STRIX_HOST_UID:-}" ] && [ "${STRIX_HOST_UID}" != "0" ] && [ "${STRIX_HOST_UID}" != "$(id -u)" ]; then
  exec sudo -E -- bash -c '
    set -e
    gid="${STRIX_HOST_GID:-$STRIX_HOST_UID}"
    old_uid="$1"
    old_gid="$2"
    export PATH="$3"
    shift 3
    sed -i "s|^pentester:x:${old_uid}:${old_gid}:|pentester:x:${STRIX_HOST_UID}:${gid}:|" /etc/passwd
    sed -i "s|^pentester:x:${old_gid}:|pentester:x:${gid}:|" /etc/group
    chown -R "${STRIX_HOST_UID}:${gid}" /home/pentester /app/certs
    chown "${STRIX_HOST_UID}:${gid}" /workspace
    exec setpriv --reuid "${STRIX_HOST_UID}" --regid "${gid}" --init-groups "$0" "$@"
  ' "$0" "$(id -u)" "$(id -g)" "$PATH" "$@"
fi

if [ "${STRIX_DISABLE_PROXY:-}" = "1" ]; then
  echo "Proxy disabled — skipping the proxy and its configuration."
else

PROXY_ADDRESS=127.0.0.1:48080
PROXY_LOG=/tmp/owlpellet.log
PROXY_FOLDER="$(dirname "$OWLPELLET_HISTORY")"

mkdir -p -m 700 "$PROXY_FOLDER"
PROXY_ARGS=(-listen "$PROXY_ADDRESS" -history "$OWLPELLET_HISTORY" -ca /app/certs)
if [ -n "${OWLPELLET_UPSTREAM:-}" ]; then
  PROXY_ARGS+=(-upstream "$OWLPELLET_UPSTREAM")
fi
# Without the proxy nothing in here has a network, so it is started again if it ever ends.
(while true; do owlpellet "${PROXY_ARGS[@]}" >>"$PROXY_LOG" 2>&1 || true; sleep 0.5; done) &

PROXY_READY=false
for _ in {1..150}; do
  if (exec 3<>"/dev/tcp/${PROXY_ADDRESS/://}") 2>/dev/null; then
    PROXY_READY=true
    break
  fi
  sleep 0.2
done
if [ "$PROXY_READY" = false ]; then
  echo "ERROR: the proxy did not start within 30 seconds."
  cat "$PROXY_LOG" 2>/dev/null || echo "(no log available)"
  exit 1
fi
echo "The proxy is ready."

# The index makes searches fast. It must not slow the traffic, so everything else goes first.
# sudo above has removed PYTHONPATH, if the user number was changed.
(while true; do PYTHONPATH=/opt/strix-python nice -n 19 /usr/bin/python3 -P -m owlpellet index >>"$PROXY_LOG" 2>&1 || true; sleep 5; done) &

echo "Configuring system-wide proxy settings..."

cat << EOF | sudo tee /etc/profile.d/proxy.sh
export http_proxy=http://${PROXY_ADDRESS}
export https_proxy=http://${PROXY_ADDRESS}
export HTTP_PROXY=http://${PROXY_ADDRESS}
export HTTPS_PROXY=http://${PROXY_ADDRESS}
export ALL_PROXY=http://${PROXY_ADDRESS}
export NO_PROXY=localhost,127.0.0.1
export REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
EOF

cat << EOF | sudo tee /etc/environment
http_proxy=http://${PROXY_ADDRESS}
https_proxy=http://${PROXY_ADDRESS}
HTTP_PROXY=http://${PROXY_ADDRESS}
HTTPS_PROXY=http://${PROXY_ADDRESS}
ALL_PROXY=http://${PROXY_ADDRESS}
NO_PROXY=localhost,127.0.0.1
EOF

cat << EOF | sudo tee /etc/wgetrc
use_proxy=yes
http_proxy=http://${PROXY_ADDRESS}
https_proxy=http://${PROXY_ADDRESS}
EOF

# Use POSIX `.` (not the bashism `source`) so these lines are safe when the rc
# files are read by a POSIX shell (e.g. `sh -lc`), which otherwise fails with
# "source: not found". `.` is understood by bash, zsh, and dash alike.
echo ". /etc/profile.d/proxy.sh" >> ~/.bashrc
echo ". /etc/profile.d/proxy.sh" >> ~/.zshrc

. /etc/profile.d/proxy.sh

echo "✅ System-wide proxy configuration complete"

echo "Adding CA to browser trust store..."
sudo -u pentester mkdir -p /home/pentester/.pki/nssdb
sudo -u pentester certutil -N -d sql:/home/pentester/.pki/nssdb --empty-password
sudo -u pentester certutil -A -n "owlpellet" -t "C,," -i /app/certs/ca.crt -d sql:/home/pentester/.pki/nssdb
echo "✅ CA added to browser trust store"

fi

mkdir -p /workspace/.agent-browser-screenshots

echo "✅ Container ready"

cd /workspace
exec "$@"
