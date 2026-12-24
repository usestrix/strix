---
# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
name: naabu
description: Port scanning without nmap - naabu syntax with host input, scan-type, verification, and rate controls, closed versus silent ports, UDP, and service identification.
---

# Naabu CLI Playbook

Official docs:
- https://docs.projectdiscovery.io/opensource/naabu/usage
- https://docs.projectdiscovery.io/opensource/naabu/running
- https://github.com/projectdiscovery/naabu

Canonical syntax:
`naabu [flags]`

High-signal flags:
- `-host <host>` single host
- `-list, -l <file>` hosts list
- `-p <ports>` explicit ports (supports ranges)
- `-p -` all ports
- `-pf <file>` ports from a file; `/workspace/.strix/checks/ports-100.txt` and `ports-1000.txt` next to it hold the most common ones
- `-exclude-ports <ports>` exclusions
- `-scan-type <s|c|syn|connect>` SYN or CONNECT scan
- `-Pn` skip host discovery
- `-rate <n>` packets per second
- `-c <n>` worker count
- `-timeout <ms>` per-probe timeout in milliseconds
- `-retries <n>` retry attempts
- `-proxy <socks5://host:port>` SOCKS5 proxy
- `-verify` verify discovered open ports
- `-j, -json` JSONL output
- `-silent` compact output
- `-o <file>` output file

Agent-safe baseline for automation:
`naabu -list hosts.txt -pf /workspace/.strix/checks/ports-100.txt -scan-type c -Pn -rate 300 -c 25 -timeout 1000 -retries 1 -verify -silent -j -o naabu.jsonl`

Common patterns:
- Port range with controlled rate:
  `naabu -list hosts.txt -p 1-1024 -scan-type c -rate 300 -c 25 -timeout 1000 -retries 1 -verify -silent -o naabu.txt`
- Focused web-ports sweep:
  `naabu -list hosts.txt -p 80,443,8080,8443 -scan-type c -rate 300 -c 25 -timeout 1000 -retries 1 -verify -silent`
- Single-host quick check:
  `naabu -host target.tld -p 22,80,443 -scan-type c -rate 300 -c 25 -timeout 1000 -retries 1 -verify`
- Root SYN mode (if available):
  `sudo naabu -list hosts.txt -p 1-1024 -scan-type syn -rate 500 -c 25 -timeout 1000 -retries 1 -verify -silent`

Critical correctness rules:
- Use `-scan-type connect` when running without root/privileged raw socket access.
- Always set `-timeout` explicitly; it is in milliseconds.
- Set `-rate` explicitly to avoid unstable or noisy scans.
- `-timeout` is in milliseconds, not seconds.
- Keep port scope tight: prefer explicit important ports unless broader coverage is explicitly required.
- Do not spam traffic; start with the smallest useful port set and conservative rate/worker settings.
- Prefer `-verify` before handing ports to follow-up scanners.
- Say in the report which ports were asked for. A list of common ports does not cover the others.
- Naabu lists open ports only. Its silence does not tell a closed port from a filtered one, or from a scan that did not finish.
- Do not use `-sV`, `-uP`, or `-nmap-cli`: they need files or programs of nmap, which is not in the sandbox. `-sV` then prints one warning, exits 0, and names no service.

Usage rules:
- Keep host discovery behavior explicit (`-Pn` or default discovery).
- Use `-j -o <file>` for automation pipelines.
- Prefer `-p 22,80,443,8080,8443` before considering larger sweeps.
- Do not use `-h`/`--help` for normal flow unless absolutely necessary.

Closed or silent (TCP, one address, no special rights, also under hard scope):
- `timeout 120 python3 /workspace/.strix/checks/port_probe.py <ip> 22,80,443,8000-8100 50 20 2 10`
- Arguments: address (not a name), ports, connections per second, parallel connections, attempts for silent ports, how many greetings to read.
- `states` has one letter per port in the order asked: `o` open, `c` closed (refused), `s` silent (filtered or lost). `greetings` holds what services such as SSH, FTP, or mail servers say by themselves.
- It prints only when every port has a result, so no output means the scan did not finish.
- Set the `timeout` to more than ports x attempts / rate, plus a few seconds.

UDP:
- No tool here replaces a UDP port scan of nmap. Do not scan UDP ports in bulk; ask with the client of the protocol: `dig @<ip> version.bind chaos txt`, `snmpget` (package `snmp`), or a request in Python.
- An answer proves the service. With a connected socket in Python, `ConnectionRefusedError` means closed. No answer means open or filtered: report it as unknown.

What is behind an open port (weaker than `nmap -sV`: no single command, fewer products, versions only if the service states them):
1. Web: `httpx -title -server -td -tls-grab`. Other TLS: `openssl s_client -connect <ip>:<port>`.
2. Services that speak first: the greetings above, or `timeout 5 nc -nv <ip> <port>`.
3. Services that wait: `printf 'PING\r\n' | timeout 3 nc -n <ip> 6379`, or the client of the protocol.
4. Known products: pick matching templates from `/opt/amberowl-rules/nuclei-templates/network/detection`, for example `nuclei -u <ip>:22 -t /opt/amberowl-rules/nuclei-templates/network/detection/openssh-detect.yaml -duc -ni`.
   Do not run the whole folder against one port: it connects well over a hundred times at once, SSH servers then refuse, and nuclei still says "No results found".
- A port number alone is a guess. Say "unidentified" when nothing answered, and never build a CVE claim on the port number.

Failure recovery:
- If privileged socket errors occur, switch to `-scan-type c`.
- If scans are slow or lossy, lower `-rate`, lower `-c`, and tighten `-p`.
- If many hosts appear down, compare runs with and without `-Pn`.

If uncertain, query web_search with:
`site:docs.projectdiscovery.io naabu <flag> usage`
