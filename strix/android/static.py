"""Read-only Android baseline rules. Source declarations are never a merged manifest."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from xml.parsers import expat

from pygments.lexers.jvm import GroovyLexer, JavaLexer, KotlinLexer
from pygments.token import Comment, String


ANDROID = "http://schemas.android.com/apk/res/android}"
MAX_FILE = 4 * 1024 * 1024


@dataclass
class Observation:
    rule: str
    path: str
    value: str
    line: int | None = None
    severity: str | None = None
    advice: str = ""


@dataclass
class Stage:
    metadata: dict[str, Any] = field(default_factory=dict[str, Any])
    observations: list[Observation] = field(default_factory=list[Observation])
    errors: list[str] = field(default_factory=list[str])


@dataclass
class Element:
    tags: tuple[str, ...]
    attrs: dict[str, str]
    line: int


def elements(data: bytes) -> list[Element]:
    if len(data) > MAX_FILE:
        raise ValueError("XML exceeds 4 MiB limit")
    parser = expat.ParserCreate(namespace_separator="}")
    tags: list[str] = []
    result: list[Element] = []

    def start(tag: str, attrs: dict[str, str]) -> None:
        if len(tags) >= 128 or len(result) >= 50_000:
            raise ValueError("XML exceeds Android baseline complexity limit")
        tags.append(tag)
        result.append(Element(tuple(tags), attrs, parser.CurrentLineNumber))

    def reject_doctype(*_args: object) -> None:
        raise ValueError("DOCTYPE is not supported in Android resources")

    parser.StartDoctypeDeclHandler = reject_doctype
    parser.StartElementHandler = start

    def end(_tag: str) -> None:
        tags.pop()

    parser.EndElementHandler = end
    try:
        parser.Parse(data, True)  # noqa: FBT003 -- positional-only isfinal
    except expat.ExpatError as exc:
        raise ValueError(f"Invalid XML: {exc}") from exc
    return result


def manifest(stage: Stage, path: str, data: bytes, *, packaged: bool) -> str:
    nodes = elements(data)
    if not nodes or nodes[0].tags != ("manifest",):
        raise ValueError("Expected an Android manifest")
    app = next((n for n in nodes if n.tags == ("manifest", "application")), None)
    scope: dict[str, Any] = {
        "package": nodes[0].attrs.get("package"),
        "permissions": sorted(
            {
                n.attrs[ANDROID + "name"]
                for n in nodes
                if n.tags[-1] in {"uses-permission", "uses-permission-sdk-23"}
                and ANDROID + "name" in n.attrs
            }
        ),
    }
    stage.metadata.setdefault("manifests", {})[path] = scope
    for node in nodes:
        if node.tags == ("manifest", "uses-sdk"):
            scope.update(
                {
                    key: node.attrs.get(ANDROID + key)
                    for key in ("minSdkVersion", "targetSdkVersion")
                }
            )
    if app is None:
        if packaged:
            raise ValueError("Packaged manifest has no application element")
        return ""
    config = app.attrs.get(ANDROID + "networkSecurityConfig", "")
    for key in ("debuggable", "allowBackup", "usesCleartextTraffic", "networkSecurityConfig"):
        value = app.attrs.get(ANDROID + key)
        if value is None and not packaged:
            continue
        default = {"debuggable": "false (default)", "allowBackup": "true (platform default)"}
        severity = None
        advice = ""
        if packaged and key == "debuggable" and value == "true":
            severity, advice = "medium", "Disable debugging in the distributed build variant."
        if packaged and key == "usesCleartextTraffic" and value == "true" and not config:
            severity, advice = "low", "Prefer TLS and restrict any necessary cleartext exceptions."
        stage.observations.append(
            Observation(
                key,
                path,
                value or default.get(key, "not declared"),
                None if packaged else app.line,
                severity,
                advice,
            )
        )
    return config


def network_config(stage: Stage, path: str, data: bytes, *, packaged: bool) -> None:
    nodes = elements(data)
    if not nodes or nodes[0].tags != ("network-security-config",):
        if packaged:
            raise ValueError("Expected a network-security-config resource")
        return
    for node in nodes:
        if node.tags[-1] not in {"base-config", "domain-config"}:
            continue
        if (value := node.attrs.get("cleartextTrafficPermitted")) is not None:
            stage.observations.append(
                Observation(
                    f"{node.tags[-1]}.cleartextTrafficPermitted",
                    path,
                    value,
                    None if packaged else node.line,
                    "low" if packaged and value == "true" else None,
                    "Prefer TLS. This policy declaration does not establish observed traffic.",
                )
            )


_CODE_CHECKS = {
    "WebView debugging enabled in source": re.compile(
        r"\bWebView\s*\.\s*setWebContentsDebuggingEnabled\s*\(\s*true\s*\)"
    ),
    "WebView universal file URL access requested in source": re.compile(
        r"\b(?:setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)"
        r"|allowUniversalAccessFromFileURLs\s*=\s*true\b)"
    ),
    "Gradle debuggable declaration": re.compile(
        r"\b(?:isDebuggable|debuggable)\s*(?:=\s*)?(true|false)\b"
    ),
}


def source_code(stage: Stage, path: str, text: str) -> None:
    gradle = path.endswith((".gradle", ".gradle.kts"))
    lexer = (
        GroovyLexer()
        if path.endswith(".gradle")
        else JavaLexer()
        if path.endswith(".java")
        else KotlinLexer()
    )
    code = "".join(
        re.sub(r"[^\n]", " ", token) if kind in Comment or kind in String else token
        for _, kind, token in lexer.get_tokens_unprocessed(text)
    )
    for rule, pattern in _CODE_CHECKS.items():
        if rule.startswith("Gradle") != gradle:
            continue
        for match in pattern.finditer(code):
            stage.observations.append(
                Observation(
                    rule,
                    path,
                    match.group(1) if gradle else "true",
                    code.count("\n", 0, match.start()) + 1,
                    None if gradle else "info",
                    "Check the enclosing build variant and runtime condition before release.",
                )
            )


def inspect_source(root: Path, stage: Stage) -> None:
    ignored = {"build", "out", "node_modules", "vendor", "strix_runs"}
    count = total = 0
    for folder, dirs, files in os.walk(root, onerror=lambda exc: stage.errors.append(str(exc))):
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d not in ignored)
        for name in sorted(files):
            file = Path(folder) / name
            path = file.relative_to(root).as_posix()
            resource = file.parent.name.split("-")[0] == "xml" and file.parent.parent.name == "res"
            if not (
                name == "AndroidManifest.xml"
                or name.endswith((".java", ".kt", ".gradle", ".gradle.kts"))
                or (resource and name.endswith(".xml"))
            ):
                continue
            if file.is_symlink() or not file.is_file():
                continue
            try:
                size = file.stat().st_size
                count += 1
                total += size
                if count > 20_000 or total > 250 * 1024 * 1024:
                    raise OverflowError("Android source scan limit exceeded")
                if size > MAX_FILE:
                    stage.errors.append(f"{path}: file exceeds 4 MiB limit")
                    continue
                data = file.read_bytes()
                if name == "AndroidManifest.xml":
                    manifest(stage, path, data, packaged=False)
                elif resource:
                    network_config(stage, path, data, packaged=False)
                else:
                    source_code(stage, path, data.decode("utf-8-sig"))
            except (OSError, ValueError) as exc:
                stage.errors.append(f"{path}: {exc}")
    stage.metadata["files_reviewed_or_attempted"] = count
    if not stage.metadata.get("manifests"):
        stage.errors.append("No readable AndroidManifest.xml in the supplied source tree.")
