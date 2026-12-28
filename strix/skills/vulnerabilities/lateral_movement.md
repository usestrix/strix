---
name: lateral_movement
description: Post-foothold lateral movement — credential harvesting and reuse, host-to-host pivoting and tunneling, and chain-state tracking across an authorized internal engagement
---

# Lateral Movement

A foothold is a means, not an end. Once an exploit, a leaked secret, or a compromised session gives you a position inside the environment, the question becomes what that position actually reaches: which other in-scope hosts accept the same identity, and what does crossing that boundary cost the organization. This skill covers that movement generically, across any foothold type and any OS. Use `active_directory` when the next hop is Kerberos/NTLM/AD-specific, and `internal_network` for the discovery methodology once you have a vantage point to scan from — this skill picks up at "I already hold access," not before.

## Attack Surface

**Foothold types**
- Command execution (RCE, uploaded webshell, SSRF reaching an internal admin surface)
- Leaked long-lived secrets (repo history, CI logs, config files, object storage)
- A compromised container, VM, or cloud instance role
- A hijacked session or stolen token

**Harvestable material at a foothold**
- Local files, environment variables, shell history, application config and `.env` files
- SSH private keys, `known_hosts`, and a live `ssh-agent` socket
- Browser-saved credentials and session cookies, password manager exports if in scope
- CI/CD secrets (pipeline env vars, cached credential helpers, deploy keys)
- Cloud instance metadata services and their issued role credentials
- Container/pod service-account tokens and mounted secrets
- In-memory secrets in running processes (connection strings in process args, `/proc/<pid>/environ`)

**Reuse surfaces**
- SSH, RDP, WinRM, VNC on sibling hosts
- Databases and internal APIs reachable from the foothold but not from outside
- Admin panels, source control, CI systems, and cloud consoles sharing the same identity

## Credential and Secret Harvesting

```bash
# Shell and command history
cat ~/.bash_history ~/.zsh_history 2>/dev/null

# Keys, certs, and config likely to carry secrets
find / -xdev \( -iname "*.env" -o -iname "id_rsa*" -o -iname "id_ed25519*" \
  -o -iname "*.pem" -o -iname "*.pfx" -o -iname "known_hosts" \) \
  -not -path "*/proc/*" 2>/dev/null

# Environment of the current and (where readable) other processes
env
for p in /proc/[0-9]*/environ; do strings "$p" 2>/dev/null; done

# Cloud instance metadata (AWS; use IMDSv2 token flow where enforced)
curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/
# Azure
curl -s -H "Metadata: true" "http://169.254.169.254/metadata/instance?api-version=2021-02-01"
# GCP
curl -s -H "Metadata-Flavor: Google" \
  "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"

# Kubernetes service-account token and CA
cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null
```

An empty or missing metadata/service-account response is not proof the foothold carries no privileged identity — confirm the mechanism is actually absent (no role attached, IMDSv2 enforced and unauthenticated calls blocked) rather than assuming it from one failed request.

## Credential Reuse Testing

Harvesting a secret proves nothing until you test what it actually opens. Test reuse narrowly, against specific in-scope hosts you can already justify targeting:

- The same password across other accounts or services the foothold's user is known to hold
- An SSH private key against other in-scope hosts' authorized keys
- A cloud role's token against the specific APIs/resources it is scoped to — enumerate its actual permissions rather than assuming broad access
- A session token or API key replayed against another in-scope endpoint

A key or password that is well-formed is not a working credential. Confirm one successful authentication before recording reuse as proven, and record the identity and scope you actually obtained — not the broadest one you can imagine.

## Pivoting Mechanics

- **SSH tunneling** — `-D` for a dynamic SOCKS proxy through the foothold, `-L`/`-R` for local/remote port forwards, `-J` (ProxyJump) to chain through an intermediate host.
- **proxychains** — route arbitrary tools through an established SOCKS pivot.
- **chisel** — reverse HTTP(S) tunnel when egress is restrictive and only outbound HTTP survives.
- **ligolo-ng** — TUN-based pivot for routing a whole subnet through a foothold, useful when many hosts behind it need reaching.
- **sshuttle** — quick transparent-proxy VPN over an existing SSH foothold.
- **socat** — raw TCP relay when neither SOCKS nor SSH forwarding fits the protocol.
- **Double pivot** — chain two hops when the target segment is not directly reachable from the scanner's vantage; keep each hop's authorized target list explicit, since the second hop's reachable hosts are not automatically authorized.

Stand up a tunnel only once a specific next target justifies it — an open SOCKS proxy left running past its need expands the foothold's blast radius for no testing benefit.

## Tracking the Chain

Record every foothold with `create_note`/`update_note`: the host or asset, the access level obtained, how it was obtained (the finding id or technique), the credential and its confirmed scope, and when. The next agent — or the root agent deciding whether to spawn a dedicated pivot specialist — reads this instead of rediscovering it. See the attack-chaining discipline for how this feeds the overall chain and its reporting.

Lead each note with a short, typed key for what it holds — `host.user.name`, `host.cred.ssh_key`, `cloud.role.token`, `file.sensitive.path` — rather than a prose paragraph the next agent has to parse to find the one fact it needs. The description can stay prose; the key is what makes a growing pile of notes searchable once a chain runs through several hosts.

## Validation and Minimal Impact

Prove each hop with the smallest action that demonstrates the access, not the most:

- `id` / `whoami`, or the platform equivalent, to show the identity obtained
- Read one scoped canary file or query one scoped API — not a bulk data pull
- Show the specific boundary crossed (new host, new privilege level, new data classification), not just that a command ran

Never deploy a destructive or self-propagating payload, never install a persistent backdoor beyond what a single validation step needs, and remove anything you wrote (test files, added keys, cron entries, temporary tunnels) once the hop is proven.

## Scope Discipline

Every hop must resolve to a target the user has authorized — reachability is not authorization. A host you can reach from a foothold but that is not on the authorized target list is itself a finding (an unintended network exposure crossing a segmentation boundary); report it, do not pivot into it. Apply the same rate and footprint discipline to a pivoted-into host that you would to the original target — a foothold does not relax the engagement's limits, including credential brute-forcing, which still needs the authorization `weak_password_detection` requires.

## Testing Methodology

1. **Catalog the foothold** — current identity, environment, visible network, and any identity already attached (cloud role, service-account token).
2. **Harvest** — pull credentials and secrets available at this position; do not yet assume any of them work elsewhere.
3. **Test reuse narrowly** — validate specific, in-scope next hops; record both successes and failures.
4. **Tunnel only on demand** — stand up the minimum pivot needed for a justified next target.
5. **Prove minimal impact** — one canary action per hop; write the note recording what was gained.
6. **Decide and hand off** — continue the chain yourself, or flag it for a purpose-built next-hop agent when the next step needs different access or tooling.

## Validation

- Keep the exact harvested artifact type and source location, the specific authentication attempted, and its result (success/failure, with evidence).
- For a cloud/service-account token, show the specific API call and response it actually authorizes, not just that a token was issued.
- For a tunnel, confirm traffic actually traverses it (a connected session or forwarded request), not just that the listener started.

## False Positives

- A well-formed key or password treated as a working credential without a successful authentication.
- A listening port on the next host treated as reachable, ignoring routing, NAT, or an intervening firewall from this specific vantage.
- A metadata endpoint responding treated as credentials present — IMDSv2 hop limits, an empty role, or no attached service account can all return before you reach a secret.
- Container or namespace secrets scoped only to that container treated as proof of host-level or cluster-wide reach.
- Same subnet or VLAN treated as the same trust tier.

## Tooling

- **SSH / proxychains** — the default tunnel; check for an existing `ssh-agent` or forwarded agent before assuming keys must be copied.
- **chisel / ligolo-ng / sshuttle** — when SSH itself is not the foothold, or a full-subnet route is more efficient than one-off forwards.
- **socat** — ad hoc relays for non-SSH-friendly protocols.
- Cross-reference `internal_network` for host/service discovery from the new vantage, and `active_directory` once a Windows/AD identity is in play.

## Summary

A foothold proves one weakness; lateral movement proves what it costs. Harvest deliberately, test reuse against specific authorized targets rather than assuming it, tunnel only as far as a justified next hop requires, and record the chain as you go so the next agent — human or otherwise — picks it up instead of starting over.
