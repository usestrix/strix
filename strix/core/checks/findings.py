"""Findings the output of a fixed check proves by itself, written from templates.

No model is involved: text and severity are the same in every scan. Everything that
needs judgement stays a lead for an agent.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from cvss import CVSS3

from strix.report.cvss4 import score_cvss4
from strix.report.cvss_rating import BASE_METRICS


if TYPE_CHECKING:
    from strix.report.state import ReportState

REPORTER = "amberowl checks"
LANGUAGES = ("en", "de")
_NAMES_31 = {
    "AV": "attack_vector",
    "AC": "attack_complexity",
    "PR": "privileges_required",
    "UI": "user_interaction",
    "S": "scope",
    "C": "confidentiality",
    "I": "integrity",
    "A": "availability",
}

# One reason per metric value, English and German.
_REASONS: dict[str, tuple[str, str]] = {
    "AV:N": ("Reached over the network.", "Über das Netzwerk erreichbar."),
    "AC:L": ("No special conditions.", "Keine besonderen Bedingungen."),
    "AC:H": (
        "The attacker must be able to intercept the traffic.",
        "Der Angreifer muss den Datenverkehr abfangen können.",
    ),
    "AT:N": ("No further requirement.", "Keine weitere Voraussetzung."),
    "AT:P": (
        "Needs a position between user and server.",
        "Erfordert eine Position zwischen Benutzer und Server.",
    ),
    "PR:N": ("No account needed.", "Kein Konto nötig."),
    "UI:N": ("No action of a user needed.", "Keine Aktion eines Benutzers nötig."),
    "UI:R": ("A user must use the site.", "Ein Benutzer muss die Seite verwenden."),
    "UI:P": ("A user must use the site.", "Ein Benutzer muss die Seite verwenden."),
    "UI:A": (
        "A user must accept a certificate warning.",
        "Ein Benutzer muss eine Zertifikatswarnung bestätigen.",
    ),
    "S:U": ("Limited to this application.", "Auf diese Anwendung begrenzt."),
    "L": (
        "Part of the transferred data could be affected.",
        "Ein Teil der übertragenen Daten könnte betroffen sein.",
    ),
    "N": ("No effect was shown.", "Keine Auswirkung nachgewiesen."),
}


@dataclass(frozen=True)
class Template:
    """One finding. ``text`` holds the fields per language; ``{facts}`` is the proof."""

    vector31: str
    vector4: str
    cwe: str
    proof: str
    text: dict[str, dict[str, str]]


_NO_EFFECT_31 = "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
_NO_EFFECT_4 = "AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"

TEMPLATES: dict[str, Template] = {
    "headers": Template(
        vector31=_NO_EFFECT_31,
        vector4=_NO_EFFECT_4,
        cwe="CWE-693",
        proof="curl -skI '{target}'",
        text={
            "en": {
                "title": "HTTP security headers are missing",
                "description": "Responses lack HTTP headers with which browsers limit "
                "common attacks.\n\n{facts}",
                "impact": "The headers are an additional layer of protection. Their absence is "
                "not an attack by itself, but makes other flaws such as cross-site scripting or "
                "clickjacking easier to use.",
                "remediation_steps": "Set the missing headers centrally in the web server or "
                "framework. Introduce a Content-Security-Policy in report-only mode first and "
                "Strict-Transport-Security with a short max-age first.",
                "remediation_summary": "Set the missing security headers centrally.",
                "severity_change_conditions": "Higher if another flaw becomes exploitable "
                "because of a missing header.",
            },
            "de": {
                "title": "HTTP-Sicherheitsheader fehlen",
                "description": "In den Antworten fehlen HTTP-Header, mit denen Browser "
                "verbreitete Angriffe einschränken.\n\n{facts}",
                "impact": "Die Header sind eine zusätzliche Schutzschicht. Ihr Fehlen ist für "
                "sich genommen kein Angriff, erleichtert aber die Ausnutzung anderer Schwächen "
                "wie Cross-Site-Scripting oder Clickjacking.",
                "remediation_steps": "Die fehlenden Header zentral im Webserver oder Framework "
                "setzen. Eine Content-Security-Policy zuerst im Berichtsmodus einführen und "
                "Strict-Transport-Security zuerst mit kurzer Gültigkeit.",
                "remediation_summary": "Fehlende Sicherheitsheader zentral setzen.",
                "severity_change_conditions": "Höher, wenn eine andere Schwäche erst durch "
                "einen fehlenden Header ausnutzbar wird.",
            },
        },
    ),
    "plain_http": Template(
        vector31="AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        vector4="AV:N/AC:H/AT:P/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
        cwe="CWE-319",
        proof="curl -si '{target}'",
        text={
            "en": {
                "title": "Content is served without encryption",
                "description": "The server answers over unencrypted HTTP and does not redirect "
                "to HTTPS.\n\n{facts}",
                "impact": "Anyone who can observe the connection can read what is transferred "
                "this way.",
                "remediation_steps": "Redirect every HTTP request to HTTPS permanently and set "
                "Strict-Transport-Security on the HTTPS responses.",
                "remediation_summary": "Redirect all HTTP requests to HTTPS.",
                "severity_change_conditions": "Higher if credentials or sessions are "
                "transferred over HTTP.",
            },
            "de": {
                "title": "Inhalte werden unverschlüsselt ausgeliefert",
                "description": "Der Server antwortet über unverschlüsseltes HTTP und leitet "
                "nicht auf HTTPS um.\n\n{facts}",
                "impact": "Wer die Verbindung beobachten kann, kann die so übertragenen Inhalte "
                "lesen.",
                "remediation_steps": "Alle HTTP-Anfragen dauerhaft auf HTTPS umleiten und in den "
                "HTTPS-Antworten Strict-Transport-Security setzen.",
                "remediation_summary": "Alle HTTP-Anfragen auf HTTPS umleiten.",
                "severity_change_conditions": "Höher, wenn Zugangsdaten oder Sitzungen über "
                "HTTP übertragen werden.",
            },
        },
    ),
    "old_tls": Template(
        vector31="AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        vector4="AV:N/AC:H/AT:P/PR:N/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
        cwe="CWE-327",
        proof="testssl.sh -p '{target}'",
        text={
            "en": {
                "title": "Outdated TLS protocol versions are offered",
                "description": "The server accepts protocol versions that are no longer "
                "considered secure.\n\n{facts}",
                "impact": "Connections of old clients can use weak cryptography. An attacker "
                "who can intercept such a connection may be able to read parts of it.",
                "remediation_steps": "Offer only TLS 1.2 and TLS 1.3. Check beforehand whether "
                "old clients still need the older versions.",
                "remediation_summary": "Offer only TLS 1.2 and TLS 1.3.",
                "severity_change_conditions": "Higher if SSL 2.0 or SSL 3.0 is used by real "
                "clients or an attack on a connection is shown.",
            },
            "de": {
                "title": "Veraltete TLS-Versionen werden angeboten",
                "description": "Der Server akzeptiert Protokollversionen, die nicht mehr als "
                "sicher gelten.\n\n{facts}",
                "impact": "Verbindungen alter Clients können schwache Kryptografie verwenden. "
                "Wer eine solche Verbindung abfangen kann, kann möglicherweise Teile davon lesen.",
                "remediation_steps": "Nur TLS 1.2 und TLS 1.3 anbieten. Vorher prüfen, ob alte "
                "Clients die älteren Versionen noch brauchen.",
                "remediation_summary": "Nur TLS 1.2 und TLS 1.3 anbieten.",
                "severity_change_conditions": "Höher, wenn echte Clients SSL 2.0 oder SSL 3.0 "
                "verwenden oder ein Angriff auf eine Verbindung gezeigt wird.",
            },
        },
    ),
    "certificate": Template(
        vector31="AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        vector4="AV:N/AC:H/AT:P/PR:N/UI:A/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
        cwe="CWE-295",
        proof="testssl.sh -S '{target}'",
        text={
            "en": {
                "title": "The TLS certificate is not valid",
                "description": "Browsers reject the certificate of the server or warn about "
                "it.\n\n{facts}",
                "impact": "Users get used to dismissing the warning. An attacker who can "
                "intercept the connection could then present a certificate of their own without "
                "being noticed.",
                "remediation_steps": "Install a valid certificate for every host name in use "
                "and renew it automatically. Monitor the expiry date.",
                "remediation_summary": "Install a valid certificate and renew it automatically.",
                "severity_change_conditions": "Lower if only clients with a pinned certificate "
                "connect, higher if an interception is shown.",
            },
            "de": {
                "title": "Das TLS-Zertifikat ist nicht gültig",
                "description": "Browser lehnen das Zertifikat des Servers ab oder warnen "
                "davor.\n\n{facts}",
                "impact": "Benutzer gewöhnen sich daran, die Warnung zu bestätigen. Wer die "
                "Verbindung abfangen kann, könnte dann unbemerkt ein eigenes Zertifikat "
                "vorlegen.",
                "remediation_steps": "Für jeden verwendeten Hostnamen ein gültiges Zertifikat "
                "einrichten und automatisch erneuern. Das Ablaufdatum überwachen.",
                "remediation_summary": "Gültiges Zertifikat einrichten und automatisch erneuern.",
                "severity_change_conditions": "Niedriger, wenn sich nur Clients mit fest "
                "hinterlegtem Zertifikat verbinden, höher, wenn ein Abfangen gezeigt wird.",
            },
        },
    ),
}

_COMMON = {
    "en": {
        "technical_analysis": "Measured directly on the server's responses.\n\n{facts}",
        "poc_description": "The following command shows the behaviour.",
        "assumptions": "The measurement shows the state at the time of the test, without a login.",
        "confidence_rationale": "The server's response shows the state directly.",
    },
    "de": {
        "technical_analysis": "Direkt an den Antworten des Servers gemessen.\n\n{facts}",
        "poc_description": "Der folgende Befehl zeigt das Verhalten.",
        "assumptions": "Die Messung zeigt den Zustand zum Zeitpunkt des Tests, ohne Anmeldung.",
        "confidence_rationale": "Die Antwort des Servers zeigt den Zustand direkt.",
    },
}


def _reasons(vector: str, version: str, language: str) -> dict[str, str]:
    values = dict(part.split(":") for part in vector.split("/"))
    column = LANGUAGES.index(language)
    return {
        metric: (_REASONS.get(f"{metric}:{values[metric]}") or _REASONS[values[metric]])[column]
        for metric in BASE_METRICS[version]
    }


def _rating(template: Template, version: str, language: str) -> dict[str, Any]:
    if version == "4.0":
        vector = f"CVSS:4.0/{template.vector4}"
        cvss4, error = score_cvss4(vector)
        if cvss4 is None:
            raise ValueError(error or vector)
        return {
            "severity": str(cvss4["severity"]),
            "cvss": float(cvss4["score"]),
            "cvss_version": version,
            "cvss_vector": str(cvss4["vector"]),
            "cvss4": cvss4,
            "cvss_rationale": _reasons(template.vector4, version, language),
        }
    vector = f"CVSS:3.1/{template.vector31}"
    rated = CVSS3(vector)
    severity = str(rated.severities()[0]).lower()
    values = dict(part.split(":") for part in template.vector31.split("/"))
    return {
        "severity": "info" if severity == "none" else severity,
        "cvss": float(rated.scores()[0]),
        "cvss_version": version,
        "cvss_vector": vector,
        "cvss_breakdown": {_NAMES_31[metric]: value for metric, value in values.items()},
        "cvss_rationale": _reasons(template.vector31, version, language),
    }


def build(
    name: str, facts: list[str], target: str, *, version: str, language: str
) -> dict[str, Any]:
    """The fields of a report for template ``name`` with ``facts`` as its proof."""
    template = TEMPLATES[name]
    listed = "\n".join(f"- `{fact}`" for fact in sorted(facts))
    texts = {**_COMMON[language], **template.text[language]}
    # Not format(): a fact of the target may contain braces.
    fields: dict[str, Any] = {key: text.replace("{facts}", listed) for key, text in texts.items()}
    address = target if name != "plain_http" else sorted(facts)[0].split(" ")[0]
    return {
        **fields,
        **_rating(template, version, language),
        "target": target,
        "poc_script_code": template.proof.replace("{target}", address.replace("'", "%27")),
        "evidence": listed,
        "confidence": "high",
        "fix_effort": "low",
        "cwe": template.cwe,
        "agent_name": REPORTER,
    }


def file_finding(
    state: ReportState,
    name: str,
    facts: list[str],
    target: str,
    *,
    version: str,
    language: str,
    report_id: str = "",
) -> str:
    """File the finding, or update ``report_id`` when this scan filed it before."""
    fields = build(name, facts, target, version=version, language=language)
    own = {r.get("id") for r in state.vulnerability_reports if r.get("agent_name") == REPORTER}
    if report_id in own:
        state.update_vulnerability_report(
            report_id,
            {key: fields[key] for key in ("description", "technical_analysis", "evidence")},
            update_reason="The fixed check ran again",
            updated_by_agent_name=REPORTER,
        )
        return report_id
    return state.add_vulnerability_report(**fields)
