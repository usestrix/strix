#!/bin/sh
# Strix fork: sandbox entrypoint wrapper.
#
# Under --hard-scope (STRIX_HARD_SCOPE=1) the network warden must lock the
# sandbox's network and point its resolver at the warden's dnsmasq before
# the proxy and the tools start; otherwise they could cache the old resolver.
# Strix creates the ready marker as root once the warden is up. Without hard
# scope this is a plain pass-through to the upstream entrypoint.
if [ "${STRIX_HARD_SCOPE:-}" = "1" ]; then
    waited=0
    while [ ! -f /run/strix-scope/ready ]; do
        waited=$((waited + 1))
        if [ "${waited}" -gt 600 ]; then
            echo "strix: the hard-scope warden did not get ready; not starting" >&2
            exit 1
        fi
        sleep 0.1
    done
fi
exec docker-entrypoint.sh "$@"
