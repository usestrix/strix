"""The helper that runs trivy and gitleaks over source code inside the sandbox.

It hands over a reduced result only: no secret, no commit message, no name of an author.
Files in the code under test must not decide what the tools look at, so both get their
settings from here and the code through a link with a random name.
"""

from __future__ import annotations

from typing import Any


SOURCE_PROBE_PATH = "/workspace/.strix/checks/source_probe.py"
RESULTS_FOLDER = "/workspace/.strix/checks/results"
DATABASE_FOLDER = "/tmp/amberowl-trivy"  # noqa: S108  # nosec B108 - inside the sandbox

_PROBE = '''\
"""usage: source_probe.py dependencies|secrets FOLDER SECONDS HISTORY DATABASE UNPACKED RESULT"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

KIND, SOURCE, SECONDS, HISTORY, DATABASE, UNPACKED, RESULT = sys.argv[1:]
END = time.monotonic() + int(SECONDS)
MOST = 20000
MOST_PACKAGES = 100000
MOST_UNREAD = 1000
PYTHON = ("pip", "pipenv", "poetry", "uv", "pylock")
SKIPPED = {".git", "node_modules", "vendor", ".venv", "venv", "bower_components"}
# Files that name dependencies, and the types trivy reads their versions as.
MANIFESTS = {
    "package.json": ("npm", "yarn", "pnpm", "bun"),
    "pyproject.toml": PYTHON,
    "Pipfile": PYTHON,
    "requirements.txt": PYTHON,
    "setup.py": PYTHON,
    "pom.xml": ("pom",),
    "build.gradle": ("gradle",),
    "build.gradle.kts": ("gradle",),
    "Gemfile": ("bundler",),
    "composer.json": ("composer",),
    "Cargo.toml": ("cargo",),
    "go.mod": ("gomod",),
    "pubspec.yaml": ("pub",),
    "mix.exs": ("hex",),
    "Package.swift": ("swift",),
    "Podfile": ("cocoapods",),
    ".csproj": ("nuget", "dotnet-core", "packages-props"),
    ".fsproj": ("nuget", "dotnet-core", "packages-props"),
    ".vbproj": ("nuget", "dotnet-core", "packages-props"),
}


def run(command, **options):
    left = max(1, END - time.monotonic())
    return subprocess.run(command, capture_output=True, timeout=left, **options)


def no_login(text):
    """An address can carry a password before the host and a token after the path."""
    text = str(text or "")
    if "://" not in text:
        return text
    return re.split("[?#]", re.sub(r"(?<=//)[^/\\s]*@", "", text))[0]


def dependencies(work):
    if not os.path.isfile(DATABASE):
        return {"skipped": "the sandbox image has no database of known flaws"}
    ready = os.path.join(UNPACKED, "ready")
    if not os.path.exists(ready):
        shutil.rmtree(UNPACKED, ignore_errors=True)
        os.makedirs(UNPACKED)
        if run(["tar", "-xzf", DATABASE, "-C", UNPACKED, "--no-same-owner"]).returncode:
            return {"error": "the database could not be unpacked"}
        open(ready, "w").close()
    with open(os.path.join(UNPACKED, "db", "metadata.json")) as file:
        state = json.load(file)["UpdatedAt"][:19]
    report = os.path.join(work, "report.json")
    command = ["trivy", "fs", "--quiet", "--config", "", "--ignorefile", "", "--secret-config", ""]
    command += ["--cache-dir", UNPACKED, "--cache-backend", "memory", "--skip-db-update"]
    command += ["--skip-java-db-update", "--offline-scan", "--skip-version-check"]
    command += ["--disable-telemetry", "--scanners", "vuln", "--list-all-pkgs"]
    command += ["--timeout", SECONDS + "s", "--format", "json", "--output", report]
    if run([*command, SOURCE], cwd=work).returncode:
        return {"error": "trivy ended with an error"}
    with open(report) as file:
        results = json.load(file).get("Results") or []
    files, hits = {}, []
    for entry in results:
        if entry.get("Class") != "lang-pkgs":
            continue
        packages = files.setdefault(entry["Target"], {"type": entry["Type"], "packages": {}})
        for package in entry.get("Packages") or []:
            versions = packages["packages"].setdefault(no_login(package["Name"]), [])
            version = no_login(package.get("Version")) or "unknown"
            if version not in versions:
                versions.append(version)
        relation = {p.get("ID"): p.get("Relationship", "") for p in entry.get("Packages") or []}
        for flaw in entry.get("Vulnerabilities") or []:
            hits.append(
                {
                    "file": entry["Target"],
                    "package": no_login(flaw["PkgName"]),
                    "version": no_login(flaw["InstalledVersion"]),
                    "id": flaw["VulnerabilityID"],
                    "severity": flaw.get("Severity", "UNKNOWN"),
                    "fixed": no_login(flaw.get("FixedVersion")),
                    "relation": relation.get(flaw.get("PkgID"), ""),
                }
            )
    missing = unread(files)
    kept, count = {}, 0
    for path, entry in files.items():
        count += len(entry["packages"])
        if count <= MOST_PACKAGES:
            kept[path] = entry
    cut = len(kept) < len(files) or len(missing) > MOST_UNREAD
    found = {"state": state, "files": kept, "hits": hits, "unread": missing[:MOST_UNREAD]}
    return {**found, "cut": cut}


def unread(files):
    """Files that name dependencies whose versions trivy found nowhere near."""
    known = {}
    for path, entry in files.items():
        if entry["packages"]:
            known.setdefault(entry["type"], set()).add(os.path.dirname(path))
    found = []
    for folder, folders, names in os.walk(SOURCE):
        folders[:] = sorted(set(folders) - SKIPPED)
        here = os.path.relpath(folder, SOURCE)
        here = "" if here == "." else here
        # A lock file further up counts only if that folder says it has parts.
        near, up = {here}, here
        while up:
            up = os.path.dirname(up)
            if has_parts(os.path.join(SOURCE, up)):
                near.add(up)
        for name in sorted(names):
            kinds = MANIFESTS.get(name) or MANIFESTS.get(os.path.splitext(name)[1]) or ()
            path = os.path.join(folder, name)
            read = any(known.get(kind, set()) & near for kind in kinds)
            if kinds and (not read or loose(path)) and names_dependencies(path):
                found.append(os.path.join(here, name))
    return found


def has_parts(folder):
    for name in ("package.json", "pnpm-workspace.yaml", "Cargo.toml", "pyproject.toml",
                 "pubspec.yaml", "mix.exs"):
        try:
            with open(os.path.join(folder, name), errors="replace") as file:
                text = file.read(1000000)
        except OSError:
            continue
        if "workspace" in text or "apps_path" in text or name == "pnpm-workspace.yaml":
            return True
    return False


def loose(path):
    """A requirements.txt with lines that trivy leaves out, as they name no version."""
    if os.path.basename(path) != "requirements.txt":
        return False
    try:
        with open(path, errors="replace") as file:
            lines = [line.strip() for line in file.read(1000000).splitlines()]
    except OSError:
        return True
    return any(line and line[0] not in "#-" and "==" not in line for line in lines)


def names_dependencies(path):
    try:
        with open(path, errors="replace") as file:
            text = file.read(1000000)
    except OSError:
        return True
    name = os.path.basename(path)
    if name in ("package.json", "composer.json"):
        try:
            data = json.loads(text)
            wanted = ("dependencies", "optionalDependencies", "require")
            return any(set(data.get(key) or ()) - {"php"} for key in wanted)
        except (ValueError, AttributeError, TypeError, RecursionError):
            return True
    if name == "requirements.txt":
        return any(line.strip() and not line.lstrip().startswith("#") for line in text.splitlines())
    if name == "go.mod":
        return "require" in text
    if name.endswith("proj"):
        return "<packagereference" in text.lower()
    if name in ("Pipfile", "Gemfile", "setup.py", "mix.exs", "Podfile"):
        return True
    return "dependenc" in text.lower() or ".package(" in text


def git_env():
    env = {name: value for name, value in os.environ.items() if not name.startswith("GIT")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
    env.update(GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1")
    return env


def plain_history(git, alone):
    """A new repository with the commits of ``git`` and nothing else of it.

    Its settings, attributes and replaced commits could hide a part or run a command.
    Returns whether there are commits to look at.
    """
    run(["git", "init", "--quiet", "--template=", alone], env=git_env(), check=True)
    own = os.path.join(alone, ".git")
    objects = os.path.realpath(os.path.join(git, "objects"))
    os.makedirs(os.path.join(own, "objects", "info"), exist_ok=True)
    with open(os.path.join(own, "objects", "info", "alternates"), "w") as file:
        file.write(objects + "\\n")
    names = ["HEAD", "packed-refs", "shallow"]
    for folder, folders, files in os.walk(os.path.join(git, "refs")):
        folders[:] = sorted(set(folders) - {"replace"})
        names += [os.path.relpath(os.path.join(folder, name), git) for name in files]
    for name in names:
        source = os.path.join(git, name)
        if os.path.isfile(source) and not os.path.islink(source):
            os.makedirs(os.path.dirname(os.path.join(own, name)), exist_ok=True)
            shutil.copyfile(source, os.path.join(own, name))
    count = run(["git", "-C", alone, "rev-list", "--all", "--count"], env=git_env())
    return not count.returncode and count.stdout.strip() not in (b"", b"0")


def leaks(mode, folder, work):
    settings = os.path.join(work, "gitleaks.toml")
    with open(settings, "w") as file:
        file.write("[extend]\\nuseDefault = true\\n")
    report = os.path.join(work, mode + ".json")
    command = ["gitleaks", mode, "--config", settings, "--ignore-gitleaks-allow", "--redact=100"]
    command += ["--gitleaks-ignore-path", os.devnull, "--exit-code", "0", "--no-banner"]
    command += ["--log-level", "error", "--report-format", "json", "--report-path", report, folder]
    done = run(command, cwd=work, env=git_env())
    if done.returncode or done.stderr.strip():
        return None
    with open(report) as file:
        return json.load(file) or []


def secrets(work):
    version = run(["gitleaks", "version"]).stdout.decode().strip()
    code = os.path.join(work, "code")
    found = leaks("dir", code + "/", work)
    if found is None:
        return {"error": "gitleaks ended with an error"}
    hits = [hit(entry, os.path.relpath(entry["File"], code)) for entry in found]
    history = ""
    if HISTORY == "yes":
        git = os.path.join(SOURCE, ".git")
        if not os.path.lexists(git):
            history = "none"
        elif not os.path.isdir(git):
            history = "unreadable"
        else:
            alone = os.path.join(work, "history")
            try:
                found = leaks("git", alone, work) if plain_history(git, alone) else None
            except (OSError, subprocess.SubprocessError):
                found = None  # What the files have stays.
            history = "unreadable" if found is None else "read"
            if os.path.exists(os.path.join(git, "shallow")):
                history = "unreadable" if found is None else "shallow"
            hits += [hit(entry, entry["File"]) for entry in found or []]
    return {"state": version, "history": history, "hits": hits}


def hit(entry, path):
    return {
        "rule": entry["RuleID"],
        "file": path,
        "line": entry["StartLine"],
        "commit": entry.get("Commit", "")[:12],
    }


def main():
    if not os.path.isdir(SOURCE):
        return {"error": "the source code is not in the sandbox"}
    work = tempfile.mkdtemp(prefix="amberowl-")
    os.symlink(SOURCE, os.path.join(work, "code"))
    try:
        found = dependencies(work) if KIND == "dependencies" else secrets(work)
    except subprocess.TimeoutExpired:
        return {"error": "time limit reached"}
    except Exception as error:
        return {"error": "an unexpected result (" + type(error).__name__ + ")"}
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if "hits" in found:
        found["cut"] = found.get("cut", False) or len(found["hits"]) > MOST
        found["hits"] = found["hits"][:MOST]
        os.makedirs(os.path.dirname(RESULT), exist_ok=True)
        with open(RESULT, "w") as file:
            json.dump(found, file, indent=1)
    return found


print(json.dumps(main()))
'''


def source_probe_files() -> list[dict[str, Any]]:
    return [{"workspace_path": SOURCE_PROBE_PATH, "content": _PROBE.encode("utf-8")}]
