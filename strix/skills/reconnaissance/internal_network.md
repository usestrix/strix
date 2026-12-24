---
# Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0)
name: internal_network
description: Internal corporate network penetration testing — host and service discovery, Active Directory infrastructure, file shares, management interfaces, credential exposure, lateral trust paths, and network segmentation
---

# Internal Network Penetration Testing

Corporate networks connect employee workstations, domain controllers, file servers, business applications, and management infrastructure. The useful attack paths often cross these roles: a printer exposes a service account, a readable deployment share contains credentials, or a database link reaches a restricted server. Discover the services, identify the principal behind each connection, and prove the access that follows.

Use this skill from an authorized office LAN, corporate VPN, jump host, or internal foothold. Pair with `active_directory` for Kerberos, AD CS, relay, and domain privilege escalation, and `weak_password_detection` for scoped credential testing with lockout controls. Use `naabu`, `httpx`, and `nuclei` for tool details while retaining the scope and coverage constraints below.

## Attack Surface

- **Identity:** AD domain controllers, DNS, LDAP/LDAPS, Kerberos, SMB, AD CS, federation and MFA infrastructure.
- **Workstations and servers:** SMB/RPC, RDP, WinRM, SSH, endpoint management agents, deployment services, local administrator reuse.
- **Shared data:** SMB shares, DFS, NFS, rsync, FTP, backup repositories, scripts, unattended installation files, application connection strings.
- **Business services:** SQL Server and linked servers, PostgreSQL/MySQL, Redis, message queues, intranet apps and nonstandard HTTP ports.
- **Management infrastructure:** vCenter/ESXi, BMC/IPMI, backup consoles, monitoring, Jenkins/NiFi, artifact stores, network-device administration.
- **Office devices:** printers/MFPs, scan-to-folder accounts, VNC control panels, SNMP, VoIP/CUCM, TFTP provisioning.
- **Network boundaries:** employee, server, management, guest/contractor, VPN, and branch-office segments; dual-homed systems and application-mediated connections between them.

## Reconnaissance

### Establish the Actual Network Path

Inspect the scanner's network namespace, especially when the scanner runs in Docker:

```bash
ip -br address
ip route
ip -6 route
cat /etc/resolv.conf
ip route get <authorized-target-ip>
```

- Check one known service before interpreting empty results. Docker subnet overlap, split DNS, VPN routing, NAT, and return paths can make the sandbox see a different network from the operator.
- `NET_RAW`/`NET_ADMIN` do not create reachability. `STRIX_DOCKER_SANDBOX_NETWORK` selects an existing Docker network; Docker Desktop host networking does not provide physical-LAN ARP/ND visibility.
- A TCP SOCKS proxy does not provide UDP, ICMP, broadcast, or arbitrary secondary RPC connections. A relayed SMB session is not a general-purpose tunnel.
- Keep the authorized address ranges, exclusions, source zones, identities, and operational limits with every delegated job. Newly discovered names, referrals, or networks require a scope check before testing.
- Group printers, storage controllers, voice systems, and OT separately from ordinary servers. Use device-specific probes and limits rather than applying server-wide version/script sweeps.

### Find Hosts Without Depending on Ping

- Start with supplied inventories, routes, internal DNS, and directory data. Query the approved resolver for `_ldap._tcp.dc._msdcs.<domain>` and `_kerberos._tcp.<domain>` SRV records; retain A and AAAA answers separately.
- With a domain account, enumerate computer objects and service SPNs. `MSSQLSvc/host:port` and instance-name SPNs reveal SQL services on unusual ports. Preserve those ports; stale SPNs are candidates, and missing SPNs do not prove absence.
- On a directly attached segment, bounded packet capture can reveal ARP/ND, DHCP, LLDP/CDP, mDNS, LLMNR, and NBNS. VPN or container silence does not describe the remote LAN. Responder analyze mode can still start listeners and capture authentication; use packet capture for observation alone.
- Use explicit IPv6 addresses from inventory, DNS, or observed neighbors; do not brute-force a `/64`. Preserve link-local zone identifiers.
- Maintain both authorized targets and observed responsive targets. A silent discovery probe must not erase a supplied asset from the assessment.

### Staged Port Discovery

Prepare numeric target and exclusion files, create a restricted `recon/` directory, and use a separate output prefix per phase and source vantage. These example rates are starting points for ordinary IT hosts; account for aggregate traffic across parallel jobs. nmap is not in the sandbox; the `naabu` skill describes what replaces it and where that is weaker.

```bash
# Offline expansion: numeric inputs only, no DNS lookups, no packets.
python3 - scope-v4.txt excluded-v4.txt > recon/targets-v4.txt <<'EOF'
import ipaddress, sys
nets = [[ipaddress.ip_network(l.strip(), strict=False) for l in open(f) if l.strip()] for f in sys.argv[1:]]
for net in nets[0]:
    for ip in net:
        if not any(ip in out for out in nets[1]):
            print(ip)
EOF

# Routed discovery with raw packets; not available under hard scope. With -sn, naabu leaves
# the file of -o empty. It can list other neighbours too: keep only addresses of the target file.
sudo naabu -sn -l recon/targets-v4.txt -rate 100 -silent -duc | grep -Fxf recon/targets-v4.txt > recon/discovery-v4.txt

# TCP coverage, including selected assets that did not answer discovery.
naabu -l selected-v4.txt -ef excluded-v4.txt -iv 4 -s c -Pn -verify -duc \
  -pf /workspace/.strix/checks/ports-1000.txt \
  -rate 100 -j -o recon/tcp-initial-v4.jsonl

# Closed or silent, per host: keep the exit status with the output.
timeout 60 python3 /workspace/.strix/checks/port_probe.py <authorized-ip> \
  22,80,135,139,443,445,3389,5985,5986 50 20 2 10 \
  > recon/states-<authorized-ip>.json; echo "exit $?"

# Explicit IPv6 targets, independently of IPv4 results.
naabu -l selected-v6.txt -ef excluded-v6.txt -iv 6 -s c -Pn -verify -duc \
  -pf /workspace/.strix/checks/ports-100.txt -rate 50 -j -o recon/tcp-initial-v6.jsonl
```

The files `ports-100.txt` and `ports-1000.txt` hold amberowl's own choice of the most common ports. Say in the report which ports were asked for; the others are not covered.

Naabu's positive-only output is not a record of completed negative checks; an interrupted empty file proves nothing. Where a closed port has to be told from a filtered one, as in a segmentation test, use `port_probe.py`: it prints a state for every port, or nothing at all if it did not finish. Its silent ports are filtered or lost, not closed.

For full TCP coverage, use `-p -` **and calculate the time first, or split into completed port batches**. At 100 probes/second, one host needs at least 656 seconds, and naabu asks silent and closed ports again (`-retries`, 3 by default). Investigate early results while the remaining coverage runs. Verify installed timeout/retry controls; streaming mode disables verification/retry features, and passive InternetDB results do not establish internal coverage.

UDP has no equivalent of an nmap scan here, so cover it by host role and say in the report that it was not swept. Ask each candidate with its own protocol: DNS (`dig`), NTP and IPMI (a request in Python), SNMP (`snmpget`), RPC (`rpcinfo`), SQL Server Browser on 1434 (a one-byte `0x02` request in Python). An answer proves the service; `ConnectionRefusedError` on a connected socket means closed; silence means open or filtered and stays an open question.

### Service Identification

No single command names services and versions here as `nmap -sV` did. Work through the open ports by kind, and record what stayed unidentified:

```bash
# Services that speak first (SSH, FTP, SMTP, MySQL): already in "greetings" of port_probe.py, or
timeout 5 nc -nv <authorized-ip> <port>

# TLS on any port: certificate names, protocol, issuer.
timeout 10 openssl s_client -connect <authorized-ip>:<port> </dev/null

# HTTP on any port, including unusual ones.
jq -r '"\(.ip):\(.port)"' recon/tcp-initial-v4.jsonl > recon/open-host-ports.txt
httpx -l recon/open-host-ports.txt -probe -title -server -td -tls-grab -duc -j -o recon/http.jsonl

# A named product: choose the matching templates, not the whole folder.
ls /opt/amberowl-rules/nuclei-templates/network/detection
nuclei -u <authorized-ip>:22 -duc -ni \
  -t /opt/amberowl-rules/nuclei-templates/network/detection/openssh-detect.yaml
```

- Preserve `(address, transport, port, hostname, source vantage, time)`. Do not merge all hosts' discovered ports into an unexplained cross-product or lose nonstandard ports in an IP-only list.
- Try HTTP, TLS, and a greeting on each unidentified port before dropping it. A port number is a guess, not protocol identification.
- Parse Naabu/httpx JSONL. Preserve closed and silent evidence from `port_probe.py`.
- Check exit status and stderr for every host; process success alone does not prove that every host completed.
- A template folder run against one port opens many connections at once. SSH servers then refuse, and nuclei still reports "No results found".

## Key Vulnerabilities and Trust Paths

### SMB Shares and Windows Management

```bash
# Protocol and signing negotiation on one server.
timeout 60 nxc smb <authorized-ip>

# Supplied identity; password prompt, bounded runtime, pinned destination.
timeout 30s smbclient -L <server-fqdn> -I <authorized-ip> -U 'DOMAIN/user' -t 5
```

- Check selected shares for deployment scripts, backup/configuration files, connection strings, and service credentials. Share visibility, directory listing, file read, and file write are separate permissions; both share and filesystem ACLs apply.
- Trace exposed credentials to the intended service and effective rights. Successful SMB authentication does not establish local admin, WinRM/RDP logon, or domain privilege.
- Validate write access with an authorized isolated canary and cleanup. Before bulk enumeration, inspect whether the tool recursively reads files, creates test files, or repeatedly authenticates.
- SMB signing support differs from enforcement. A relay hypothesis also needs a suitable source identity, destination protocol protections, current patch state, and a useful relayed action. Use `active_directory` for the specific chain; discovery does not imply permission for poisoning or forced authentication.

### Directory and Identity Infrastructure

```bash
# RootDSE metadata; not directory-wide anonymous enumeration.
timeout 15s ldapsearch -LLL -x -H ldap://<dc-fqdn> -b '' -s base \
  -l 5 -z 1 -o nettimeout=3 '(objectClass=*)' \
  defaultNamingContext namingContexts dnsHostName supportedLDAPVersion

# SQL service discovery with supplied credentials and trusted LDAPS.
timeout 60s ldapsearch -LLL -x -H ldaps://<dc-fqdn> -D '<bind-dn>' -W \
  -b '<base-dn>' -E '!pr=200/noprompt' -l 15 -z 1000 -o nettimeout=3 \
  '(servicePrincipalName=MSSQLSvc/*)' sAMAccountName servicePrincipalName
```

Establish domain names, resolver, time synchronization, bind identity, and transport/session protections before identity testing. LDAP signing, TLS, channel binding, and client policy are distinct. A size/time-limit result is incomplete inventory. Route relevant SPNs, AD CS endpoints, delegation, ACLs, and group relationships into the AD workflow; do not treat a candidate graph edge as proven access.

### Configuration Manager and Deployment Infrastructure

- Find SCCM/ConfigMgr management points with LDAP filter `(objectClass=mSSMSManagementPoint)`, retaining `dNSHostName` and `mSSMSSiteCode`. Correlate `SMS_SITE`, `SMS_DP$`, `SCCMContentLib$`, and `REMINST` shares with observed services. AD publication is optional; confirm stale objects and role indicators.
- Inspect selected deployment scripts/configuration through both SMB and distribution-point HTTP(S), including `/SMS_DP_SMSPKG$/<PackageID>/`. Blocked SMB does not protect HTTP content. Expected package readability is not itself a vulnerability; exposed secrets and resulting access are the finding.
- For authorized PXE testing, inspect media variables and accessible policies without booting a task sequence. Media certificates may enable retrieval of network-access-account, task-sequence, or collection-variable secrets. Check media protection and policy access separately; inspect tool defaults for automatic retrieval or blank-password exploitation.
- Distinguish network-access, domain-join, and task-sequence run-as accounts. Validate a recovered identity's effective rights against its intended service; SCCM association does not establish administrative access.

### NFS, Rsync, and Legacy Unix Integration

- Enumerate RPC services, exports, and rsync modules, then test selected access with the actual identity. `showmount` can miss NFSv4-only servers; a closed/filtered port 111 does not rule out NFS on 2049.
- Distinguish export/module advertisement from read/write permissions, UID mapping, root squashing, and execution consequences. A readable rsync module is not automatically a writable filesystem or RCE.
- Inspect authorized backup/configuration locations and Linux integrations with NIS/AD for credentials and trust relationships. Validate the resulting service access rather than assuming Linux root implies domain control.

```bash
timeout 10s rpcinfo -s <authorized-ip>
timeout 10s showmount -e <authorized-ip>
rsync --list-only --contimeout=5 --timeout=5 rsync://<authorized-host>/
```

### Printers, SNMP, and Voice Systems

- Test each management surface independently: web login, VNC/touchscreen, SNMP, and provisioning services can have different authentication controls.
- Start SNMP with a supplied principal and a few system OIDs. Read access does not prove write access; SNMPv3 support alone does not prove encryption. Avoid unrestricted walks because extension OIDs can execute configured commands on read.
- MFP scan-to-folder/LDAP integrations and phone provisioning files may expose service identities. Trace the account to its actual permissions. CUCM HTTP/6970 or known TFTP configuration paths can remain exposed while the web console requires authentication.
- VNC offering `None` is a lead; complete the applicable handshake before claiming access. Configuration changes or destination/passback tests need the applicable authorization and restoration.

```bash
# Set version and credentials in a protected Net-SNMP client configuration.
snmpget -t 2 -r 1 -On <authorized-ip> .1.3.6.1.2.1.1.1.0 .1.3.6.1.2.1.1.5.0
```

### Databases and Existing Service Trust

Identify authentication and query the current identity before claiming database compromise. A reachable listener, Redis `PING`, or successful login is not evidence of sensitive data access or command execution.

For SQL Server:

```sql
SELECT SYSTEM_USER AS login_name, USER_NAME() AS database_user;
SELECT name, provider, data_source, is_data_access_enabled, is_rpc_out_enabled
FROM sys.servers WHERE is_linked = 1;
```

For an in-scope existing link, a small metadata query can establish the remote identity and reachability. Link visibility depends on permissions; data access and RPC-out are separate capabilities. Do not create links or enable `xp_cmdshell` just to discover the topology. A permitted reporting link may cross zones without violating policy.

### Internal Web and Management Planes

Preserve exact HTTP schemes, ports, and Host/SNI names. Build `web-endpoints.txt` from service evidence, including unusual ports; probe every relevant address separately. Prioritize CI/CD, NiFi/Jenkins, monitoring, backup, hypervisors, BMCs, and artifact stores for exposed job/configuration data, stored backend identities, and management actions.

For direct probing from the scanner, validate a nonempty IP/CIDR allowlist, exclusion file, and approved resolver list. The scanner normally exports proxy variables for its recording proxy; bypass that proxy per command when enforcing destination IP scope and split DNS locally. With a required proxy, enforce scope and resolution at the actual proxy path instead.

```bash
env NO_PROXY='*' no_proxy='*' httpx -proxy '' -fr=false -fhr=false \
  -l web-endpoints.txt -nfs -probe -ip -sc -title -server -td -location \
  -r approved-internal-resolvers.txt -allow scope-addresses.txt -deny excluded-addresses.txt \
  -timeout 10 -retries 1 -rl 10 -t 5 -duc -j -o recon/httpx.jsonl

# Pin both address and Host/SNI; use the approved CA trust.
curl --disable --noproxy '*' --proxy '' --max-redirs 0 \
  --resolve 'app.example.test:8443:192.0.2.10' \
  --connect-timeout 5 --max-time 15 'https://app.example.test:8443/'
```

Review redirects before following them. `-probe` preserves failed httpx probes; custom resolvers prevent its public-DNS defaults from handling corporate names. Check saved configuration as well as CLI flags. Select product-specific Nuclei templates after reviewing methods, redirects, code/headless execution, and callbacks. `ENABLE_CLOUD_UPLOAD` and reporting integrations can send internal results externally; `-ni` excludes OAST-dependent templates and therefore limits coverage.

## Segmentation and Lateral Paths

Record **source zone/vantage, destination address, transport/port, expected policy, observed result, and evidence**.

- Test from the real employee, VPN, guest, or server zone. A management scanner's access does not describe a workstation's access; NAT can change the source seen by the destination.
- Pair negative tests with a reachable control and confirmation that the destination service is listening. Timeouts can come from routing, endpoint firewalls, loss, or stopped services. A TCP reset proves a response, not an application listener.
- Test IPv4/IPv6, transports, and directions separately. Do not extrapolate one blocked port into an entire VLAN boundary.
- Check dual-homed hosts, jump services, database links, backend proxies, and management platforms as application-mediated paths. A second NIC does not itself prove forwarding or exploitable access.
- Represent each chain as `starting identity/vantage → service → weakness → gained capability → next in-scope boundary`. Prove every transition and compare the resulting access with the intended policy.

## Testing Methodology

1. **Establish access** — scope/exclusions, source zone, supplied credentials, sandbox routes, internal resolver, and one known reachable service.
2. **Map the estate** — inventory, DNS/SRV, directory/SPNs, TCP, selected UDP, and explicit IPv6 targets. Keep silent assets in the coverage plan.
3. **Classify services** — domain infrastructure, workstations, shares, databases, management planes, and office devices; preserve unusual ports and vhosts.
4. **Investigate trust** — effective share access, stored service identities, management privileges, existing database links, and cross-zone application paths.
5. **Validate impact** — minimal permitted data read, role query, isolated canary write, or non-persistent identity command for authorized RCE validation. Stop a chain once its agreed impact is demonstrated.
6. **Close coverage** — reconcile every selected target/endpoint with completed results or an explicit gap; retest fixes from the same identity and vantage.

## Validation

- Preserve target/exclusion lists, exact commands, versions, timestamps, source vantage, identities, raw JSON/JSONL, relevant responses, process exits, and host timeouts. Protect credential artifacts and redact report examples.
- Distinguish confirmed vulnerability, exposed service, unvalidated hypothesis, completed negative check, and incomplete/unassessed coverage.
- For a CVE, establish affected build/configuration and reachable functionality, accounting for vendor backports. A banner match is not exploitation evidence.
- For a finding, show the exact action/data/privilege obtained and the control that breaks the path. Group shared root causes without losing per-host evidence.

## False Positives

- Ping failure or an empty interrupted scan interpreted as no hosts/services.
- An address listed because of `-Pn` interpreted as a response; successful process exit interpreted as complete per-host coverage.
- UDP silence interpreted as a closed port or as a confirmed service.
- Share/export names interpreted as file access, or authentication success interpreted as administrative rights.
- Anonymous LDAP RootDSE interpreted as anonymous directory access.
- Signing support interpreted as enforcement; an unchecked relay prerequisite interpreted as a working chain.
- Stale DNS/SPNs, wrong split-DNS answers, or Docker route overlap attributed to the target network.
- Intended service trust or unknown policy labeled a segmentation bypass.

## Tooling

- **Naabu / `port_probe.py`:** open ports across hosts, and open/closed/silent per host. Keep address families, scan type, rate, retries, and completion explicit.
- **ProjectDiscovery httpx / curl / OpenSSL / Nuclei:** HTTP/TLS and selected product checks. Verify which `httpx` executable is running; the Python CLI is a different tool.
- **dig / ip / nc / tcpdump:** internal DNS, routing, connection controls, and bounded packet observation.
- **smbclient / ldapsearch / NetExec:** Windows service and identity-aware enumeration; inspect module side effects before broad use.
- **snmpget / rpcinfo / showmount / rsync:** network devices and Unix file/service exposure.
- **Impacket / BloodHound CE / Certipy:** follow confirmed identity leads with `active_directory`.

Check tools in the actual sandbox and install only what the selected branch needs. Kali packages include `smbclient`, `ldap-utils`, `snmp`, `nfs-common`, `rpcbind`, `rsync`, and `tcpdump`. `active_directory` shows how to install NetExec. Use `exec_command` for scans, retain running session IDs, and collect completion through `write_stdin`.
