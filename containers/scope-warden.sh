#!/bin/sh
# Strix fork: network warden for --hard-scope.
#
# Runs as root with NET_ADMIN in its own container that shares the sandbox's
# network namespace (the sandbox itself has neither NET_ADMIN nor NET_RAW).
# Loads the nftables table rendered by strix/runtime/scope_warden.py in one
# atomic transaction, starts dnsmasq to resolve names and add in-scope answers
# to the allow sets, then marks itself ready. Any failure exits non-zero, and
# Strix aborts the scan instead of running it unenforced.
set -eu

: "${STRIX_NFT_RULES:?missing nftables rules}"
: "${STRIX_DNSMASQ_CONF:?missing dnsmasq config}"

printf '%s' "${STRIX_NFT_RULES}" | base64 -d > /tmp/strix.nft
printf '%s' "${STRIX_DNSMASQ_CONF}" | base64 -d > /tmp/strix-dnsmasq.conf

nft -f /tmp/strix.nft
nft list table inet strix > /dev/null

# dnsmasq forks once it listens; it drops to nobody but keeps NET_ADMIN for
# the nftables sets.
touch /tmp/strix-dns.log
chown nobody /tmp/strix-dns.log
dnsmasq --conf-file=/tmp/strix-dnsmasq.conf --pid-file=/tmp/strix-dnsmasq.pid

touch /tmp/strix-warden-ready
echo "strix scope warden: rules loaded, dnsmasq listening on 127.0.0.1:53"

# Stay alive while dnsmasq does; if it dies, lookups fail and the scope stays closed.
while kill -0 "$(cat /tmp/strix-dnsmasq.pid)" 2>/dev/null; do
    sleep 5
done
echo "strix scope warden: dnsmasq stopped; name lookups now fail (scope stays closed)" >&2
exec sleep infinity
