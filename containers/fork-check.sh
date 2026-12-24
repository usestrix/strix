#!/usr/bin/env bash
# Build-time check for the fork sandbox image (containers/Dockerfile.fork).
# Fails the build when an upstream tool went missing, a fork addition is
# absent, or a tool that parses target files is older than its last fix.
set -euo pipefail

missing=0
need() {
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "MISSING: $1" >&2
        missing=1
    fi
}

# Upstream sandbox tools (containers/Dockerfile): the fork must keep all but the proxy
# and nmap with ncat and ndiff.
for tool in sqlmap nuclei subfinder naabu ffuf httpx katana gospider \
    interactsh-client vulnx govulncheck gitleaks trufflehog trivy opengrep bandit \
    retire eslint jshint js-beautify ast-grep tree-sitter wapiti arjun dirsearch \
    wafw00f jwt_tool owlpellet chromium agent-browser jq rg python3 node uv \
    nc dig whois gdb sg pipx curl git; do
    need "$tool"
done
for path in /home/pentester/tools/JS-Snooper/js_snooper.sh \
    /home/pentester/tools/jsniper.sh/jsniper.sh /usr/local/bin/docker-entrypoint.sh; do
    [ -x "$path" ] || { echo "MISSING: $path" >&2; missing=1; }
done
for path in /opt/opengrep-rules /home/pentester/.tree-sitter/parsers \
    /app/certs/ca.crt /app/certs/ca.key; do
    [ -e "$path" ] || { echo "MISSING: $path" >&2; missing=1; }
done

# Fork additions.
for tool in exiftool john zip2john keepass2john pdf2john hashcat testssl.sh; do
    need "$tool"
done
for path in /usr/share/wordlists/rockyou.txt \
    /usr/share/seclists/Discovery/Web-Content/common.txt \
    /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt \
    /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \
    /usr/share/seclists/Usernames/top-usernames-shortlist.txt \
    /usr/share/seclists/Passwords/Common-Credentials; do
    [ -e "$path" ] || { echo "MISSING: $path" >&2; missing=1; }
done

# exiftool parses files taken from targets: 13.54 fixes CVE-2026-3102/-7580.
exif_version="$(exiftool -ver)"
if ! python3 -c 'import sys; v = tuple(int(p) for p in sys.argv[1].split(".")[:2]); sys.exit(v < (13, 54))' "$exif_version"; then
    echo "exiftool ${exif_version} is older than 13.54" >&2
    missing=1
fi

# trufflehog must be the wrapper that never verifies found secrets online.
grep -q -- "--no-verification --no-update" "$(command -v trufflehog)" || {
    echo "trufflehog is not the no-verification wrapper" >&2
    missing=1
}

# Rules of the fixed checks: complete, readable for the scan user, not writable by it.
rules=/opt/amberowl-rules
for path in "$rules/rules.json" "$rules/retire/jsrepository.json" "$rules/retire/LICENSE.md" \
    "$rules/trivy/db.tar.gz" "$rules/nuclei-templates/LICENSE.md" "$rules/nuclei-templates/http/exposures/configs/git-config.yaml"; do
    [ -r "$path" ] || { echo "MISSING: $path" >&2; missing=1; }
    if [ -w "$path" ]; then echo "$path must not be writable" >&2; missing=1; fi
done
python3 -c 'import json, sys; [json.load(open(p, encoding="utf-8")) for p in sys.argv[1:]]' \
    "$rules/rules.json" "$rules/retire/jsrepository.json" || missing=1
templates="$(nuclei -duc -silent -tl -tags kev 2>/dev/null | wc -l)"
if [ "$templates" -lt 100 ]; then
    echo "nuclei finds only ${templates} known-exploited templates" >&2
    missing=1
fi

# --hard-scope warden: nft, dnsmasq with nftset support, and both scripts.
for path in /usr/sbin/nft /usr/sbin/dnsmasq /usr/local/bin/strix-scope-warden /usr/local/bin/strix-scope-gate; do
    [ -x "$path" ] || { echo "MISSING: $path" >&2; missing=1; }
done
/usr/sbin/dnsmasq --version 2>/dev/null | grep -qw nftset || {
    echo "dnsmasq lacks nftset support" >&2
    missing=1
}

# Sandbox scripts import owlpellet to search and repeat the recorded traffic.
python3 -c 'import owlpellet' || {
    echo "the Python package owlpellet is missing or does not import" >&2
    missing=1
}
if command -v caido-cli >/dev/null 2>&1 || python3 -c 'import caido_sdk_client' 2>/dev/null; then
    echo "the proxy of the upstream image must not be in here" >&2
    missing=1
fi

for tool in nmap ncat ndiff; do
    if command -v "$tool" >/dev/null 2>&1; then echo "$tool must not ship (ADR-0041)" >&2; missing=1; fi
done
if [ -n "$(find /usr/share/seclists -name nmap-ports-top1000.txt)" ]; then
    echo "SecLists' list of nmap's ports must not ship (ADR-0041)" >&2
    missing=1
fi
for banned in /usr/share/seclists/Web-Shells /usr/share/seclists/Payloads/Zip-Bombs \
    /usr/share/nmap /usr/lib/nmap /usr/share/ncat /usr/share/wordlists/nmap.lst; do
    if [ -e "$banned" ]; then echo "$banned must not ship" >&2; missing=1; fi
done

if [ "$missing" -ne 0 ]; then
    exit 1
fi
echo "fork sandbox check passed (exiftool ${exif_version}, $(du -sh /usr/share/seclists | cut -f1) seclists)"
