"""Write the lists of nuclei templates the fixed checks run, one per scan mode.

Usage: python scripts/nuclei_lists.py <folder with nuclei-templates> <version> <day>

The folder is the state the sandbox image ships (see containers/Dockerfile.fork). Every
template passes strix/core/checks/template_filter.py; read the difference before merging.
"""

from __future__ import annotations

import collections
import hashlib
import json
import sys
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from strix.core.checks import template_filter as rules


TARGET = Path(rules.__file__).with_name("nuclei_templates.json")
# Short on purpose: common mistakes on any stack, about one request each.
QUICK = {
    "exposures/configs/aws-credentials",
    "exposures/configs/dockercfg-config",
    "exposures/configs/exposed-hg",
    "exposures/configs/exposed-svn",
    "exposures/configs/git-config",
    "exposures/configs/git-credentials-disclosure",
    "exposures/configs/htpasswd-detection",
    "exposures/configs/prometheus-metrics",
    "exposures/configs/rails-database-config",
    "exposures/configs/sftp-credentials-exposure",
    "exposures/configs/symfony-database-config",
    "exposures/configs/web-config",
    "exposures/files/appsettings-file-disclosure",
    "exposures/files/ds-store-file",
    "exposures/files/npmrc-authtoken",
    "exposures/files/terraform-tfstate-exposure",
    "exposures/logs/go-pprof-debug",
    "exposures/logs/laravel-log-file",
    "exposures/logs/trace-axd-expose",
    "misconfiguration/apache/apache-server-status",
    "misconfiguration/django-debug-config-enabled",
    "misconfiguration/laravel-debug-enabled",
    "misconfiguration/laravel-passport-keys-exposed",
    "misconfiguration/springboot/springboot-env",
    "misconfiguration/symfony/symfony-debug",
}
# Read by hand and left out, although the filter lets them pass.
LEFT_OUT = {
    "CVE-2015-1635": "a crafted range that can stop an unpatched Windows server",
    "CVE-2017-15944": "writes into a session",
    "CVE-2018-14667": "sends a serialized object that runs code",
    "CVE-2019-11043": "can crash an unpatched PHP process",
    "CVE-2020-29583": "signs in",
    "CVE-2021-42887": "signs in",
    "CVE-2021-44529": "runs code hidden in a cookie",
    "CVE-2022-41678": "uses a default login",
    "CVE-2024-20439": "signs in",
    "CVE-2024-28987": "signs in",
    "CVE-2024-29972": "opens the remote maintenance access",
    "CVE-2024-52433": "sends a serialized object",
    "CVE-2024-53704": "takes over the session of a user",
    "CVE-2024-5910": "resets the password of the administrator",
    "CVE-2024-9935": "makes the server write a file",
    "CVE-2025-34023": "uses a default login",
    "CVE-2025-49533": "sends a serialized object that runs code",
    "CVE-2026-110706": "starts the mail import",
    "CVE-2026-116548": "opens the confirmation of a booking",
    "CVE-2026-23550": "signs in",
    "CVE-2026-26190": "runs code",
    "CVE-2026-49777": "runs a command hidden in a header",
}
DEEP_SINCE = 2021


def _mode(template: dict[str, object], path: str) -> str:
    info = template["info"]
    if path.removeprefix("http/").removesuffix(".yaml") in QUICK:
        return "quick"
    number = str(template["id"]).upper()
    if not path.startswith("http/cves/") or not number.startswith("CVE-"):
        return ""
    if info["severity"] not in {"critical", "high"} or number in LEFT_OUT:  # type: ignore[index]
        return ""
    if "kev" in rules.tags_of(template):
        return "standard"
    return "deep" if int(number[4:8]) >= DEEP_SINCE else ""


def main() -> None:
    folder, version, date = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
    lists: dict[str, dict[str, object]] = {"quick": {}, "standard": {}, "deep": {}}
    left_out: collections.Counter[str] = collections.Counter()
    for file in sorted((folder / "http").rglob("*.yaml")):
        data, path = file.read_bytes(), file.relative_to(folder).as_posix()
        text = data.decode("utf-8", "replace")
        if reason := rules.reason_against(text):
            left_out[reason.partition(" ")[0]] += 1
            if path.removeprefix("http/").removesuffix(".yaml") in QUICK:
                print(f"in the quick list, but not allowed ({reason}): {path}")
            continue
        template = rules.parse(text)
        if mode := _mode(template, path):
            lists[mode][str(template["id"])] = {
                "path": path,
                "sha256": hashlib.sha256(data).hexdigest(),
                "requests": rules.request_count(template),
            }
    document = {"version": version, "date": date, **lists}
    TARGET.write_text(json.dumps(document, indent=1) + "\n", encoding="utf-8", newline="\n")
    for mode, entries in lists.items():
        requests = sum(int(entry["requests"]) for entry in entries.values())  # type: ignore[index]
        print(f"{mode}: {len(entries)} templates, {requests} requests")
    print("not allowed:", dict(left_out.most_common()))


if __name__ == "__main__":
    main()
