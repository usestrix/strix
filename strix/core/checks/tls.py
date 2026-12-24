"""TLS protocols, certificate and known weaknesses, measured with testssl.sh."""

from __future__ import annotations

import json

from strix.core.checks.web import CheckResult, CheckSpec, clean


TLS = CheckSpec("AO-TLS", "WSTG-CRYP-01", "TLS protocols and certificate")

# What each level adds. ``-U`` tests known weaknesses, ``-s -f`` ciphers and key exchange.
_OPTIONS = {
    "basic": ("-p", "-S"),
    "weaknesses": ("-p", "-S", "-U"),
    "ciphers": ("-p", "-S", "-U", "-s", "-f"),
}
_SECONDS = {"basic": 120, "weaknesses": 420, "ciphers": 900}
# testssl only writes JSON to a file. It prints nothing we need.
_SCRIPT = """\
d=$(mktemp -d) || exit 1
timeout -k 5 "$1" testssl --quiet --color 0 --warnings batch --ip one --nodns min \
--connect-timeout 10 --openssl-timeout 10 $2 --jsonfile "$d/r.json" "$3" >/dev/null 2>&1
code=$?
cat "$d/r.json" 2>/dev/null
rm -rf -- "$d"
exit $code
"""
_PROTOCOLS = ("SSLv2", "SSLv3", "TLS1", "TLS1_1", "TLS1_2", "TLS1_3")
OLD = {"SSLv2": "SSL 2.0", "SSLv3": "SSL 3.0", "TLS1": "TLS 1.0", "TLS1_1": "TLS 1.1"}
_CERTIFICATE = ("cert_trust", "cert_chain_of_trust", "cert_keySize", "cert_signatureAlgorithm")
# Rated by testssl although nothing is proven, or a repetition of an old protocol.
_THEORETICAL = frozenset(
    {"BREACH", "LUCKY13", "BEAST", "BEAST_CBC_TLS1", "DNS_CAArecord", "cert_revocation"}
)
_RATED = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})


def options_for(level: str, *, gentle: bool) -> tuple[str, ...]:
    """testssl cannot keep to a rate limit, so with one only the short set runs."""
    return _OPTIONS["basic" if gentle else level]


def command_for(host: str, port: int, level: str, *, gentle: bool) -> tuple[list[str], int]:
    seconds = _SECONDS["basic" if gentle else level]
    options = " ".join(options_for(level, gentle=gentle))
    name = f"[{host}]" if ":" in host else host
    argv = ["sh", "-c", _SCRIPT, "tls", str(seconds), options, f"{name}:{port}"]
    return argv, seconds + 15


def _entries(output: str) -> list[dict[str, str]] | None:
    try:
        parsed = json.loads(output)
    except ValueError:
        return None
    if not isinstance(parsed, list):
        return None
    return [{str(k): str(v) for k, v in entry.items()} for entry in parsed if "id" in entry]


def _all(entries: list[dict[str, str]], name: str) -> str:
    """The values of ``name``. A server with two certificates has ``name <hostCert#1>`` too."""
    values = {e.get("finding", "") for e in entries if e["id"].partition(" <")[0] == name}
    return "; ".join(sorted(values))


def _certificate(result: CheckResult, entries: list[dict[str, str]], *, local: bool) -> None:
    for name in _CERTIFICATE:
        if value := _all(entries, name):
            result.observations[name] = clean(value)
    expiry = _all(entries, "cert_expirationStatus")
    problems: list[str] = []
    if expiry:
        expired = "expired" in expiry.lower()
        # Without the days left, which differ every day.
        result.observations["expired"] = "yes" if expired else "no"
        if expired:
            problems.append("the certificate has expired")
    if "does not match" in _all(entries, "cert_trust"):
        problems.append("the certificate is for another host name")
    chain = _all(entries, "cert_chain_of_trust")
    untrusted = f"the certificate chain is not trusted: {clean(chain)}"
    if local:
        # A test system: the name was changed for the sandbox, and nobody else sees it.
        result.leads.extend(problems)
    elif problems:
        result.findings["certificate"] = [f"{result.asset}: {problem}" for problem in problems]
    if "failed" in chain:
        result.leads.append(untrusted)


def evaluate(asset: str, output: str, exit_code: int, *, local: bool) -> CheckResult:
    """Read testssl's JSON. Anything it did not finish is never reported as fine."""
    result = CheckResult(TLS, asset)
    entries = _entries(output) or []
    found = {entry["id"]: entry for entry in entries}
    if not any(name in found for name in _PROTOCOLS):
        result.status = "failed"
        timed_out = exit_code in {124, 137}
        result.reason = "time limit reached" if timed_out else "no TLS answer from the target"
        return result
    # testssl writes "scanTime" after an abort too, as "Scan interrupted".
    ended = found.get("scanTime", {}).get("finding", "interrupted")
    aborted = "interrupted" in ended or any(e.get("severity") == "FATAL" for e in entries)
    if exit_code in {124, 137} or aborted:
        result.status, result.reason = "partial", "testssl did not finish"
    for name in _PROTOCOLS:
        if name in found:
            seen = found[name].get("finding", "")
            # Anything else means that testssl could not test it.
            result.observations[name] = next(
                (text for text in ("offered", "not offered") if seen.startswith(text)),
                "not measured",
            )
    old = [label for name, label in OLD.items() if result.observations.get(name) == "offered"]
    if old:
        result.findings["old_tls"] = [f"{asset}: {label}" for label in old]
    _certificate(result, entries, local=local)
    for name, entry in sorted(found.items()):
        if (
            entry.get("severity") in _RATED
            and not name.startswith(("cert", *_PROTOCOLS))
            and name not in _THEORETICAL
        ):
            text = clean(entry.get("finding", ""))
            result.observations[clean(name, 60)] = text
            result.leads.append(f"{clean(name, 60)}: {text}")
        elif entry.get("severity") == "WARN" and not name.startswith(("cert", *_PROTOCOLS)):
            # testssl could not test it: nothing to follow up, but no proof of a fix either.
            result.observations[clean(name, 60)] = clean(entry.get("finding", ""))
    return result
