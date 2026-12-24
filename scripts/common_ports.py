"""Builds the list of common ports in strix/core/checks/common_ports.py (ADR-0043).

    uv run python scripts/common_ports.py METASPLOIT_JSON NUCLEI_TEMPLATES IANA_CSV

The 100 ports of a quick scan are chosen by hand in that file. This adds the ports that
security tools expect a service on, the most used first, and fills the list up to 1000 with
the assigned system ports. Sources, only the port numbers are taken from them:

- db/modules_metadata_base.json of the Metasploit Framework (BSD-3-Clause, Rapid7)
- the folder of the nuclei templates in the sandbox image (MIT, ProjectDiscovery)
- https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv
  (CC0, IANA)

Neither data nor lists of Nmap may go in here: its licence does not fit amberowl's.
"""

import collections
import csv
import json
import re
import sys
from pathlib import Path


sys.path.insert(0, str(Path(__file__).parents[1]))

from strix.core.checks.common_ports import NAMES


SIZE = 1000
_TEMPLATE_PORT = re.compile(r"^ +port: *([0-9, ]+)$|\{\{Host(?:name)?\}\}:([0-9]+)", re.M)


def _used(modules: Path, templates: Path) -> collections.Counter[int]:
    """How many modules and templates expect a service on a port."""
    names: collections.Counter[str] = collections.Counter()
    for module in json.loads(modules.read_text("utf-8")).values():
        if "udp" not in module["path"]:
            names.update({str(module["rport"]), *map(str, module["autofilter_ports"] or [])})
    for path in templates.rglob("*.yaml"):
        found = _TEMPLATE_PORT.findall(path.read_text("utf-8", "replace"))
        names.update({port.strip() for pair in found for port in ",".join(pair).split(",")})
    ports = {name: int(name) for name in names if name.isdecimal() and 0 < int(name) < 65536}
    return collections.Counter({port: names[name] for name, port in ports.items()})


def _assigned(registry: Path) -> list[int]:
    """The system ports that have a TCP service, in their order."""
    with registry.open(encoding="utf-8", newline="") as file:
        found = {
            int(row["Port Number"])
            for row in csv.DictReader(file)
            if row["Transport Protocol"] == "tcp"
            and row["Service Name"]
            and row["Port Number"].isdecimal()
        }
    return sorted(port for port in found if 0 < port < 1024)


def main() -> None:
    used = _used(Path(sys.argv[1]), Path(sys.argv[2]))
    by_use = sorted(used, key=lambda port: (-used[port], port))
    ports = list(dict.fromkeys([*NAMES, *by_use, *_assigned(Path(sys.argv[3]))]))[:SIZE]
    if len(ports) < SIZE:
        sys.exit(f"only {len(ports)} ports")
    print(" ".join(map(str, sorted(ports[len(NAMES) :]))))


if __name__ == "__main__":
    main()
