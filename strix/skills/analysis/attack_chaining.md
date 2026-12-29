---
name: attack-chaining
description: Recognizing combinable findings, proving a multi-step attack chain to the same evidentiary bar as any single finding, documenting it, and handing off cleanly when the next hop needs a different specialist
---

# Attack Chaining

Real-world impact often comes from combination, not any single weakness: an SSRF that only reaches a metadata endpoint is a medium finding on its own; the leaked role credentials it hands you are what make it critical. This skill governs how to recognize a chain, build it with exactly the same proof discipline as a standalone finding, document it so a reader sees the whole path, and hand off to a specialist agent when the next hop needs one. It applies to every agent — chaining is not a separate task type, it is what you do with findings you already have.

## What Counts as a Chain

A chain is two or more weaknesses where exploiting one creates, exposes, or depends on the access, data, or capability the next step needs. "This could also lead to X if an attacker also had Y" is not a chain — it is a hypothesis. A chain exists only once each step is independently demonstrated, in order, on the actual target.

## A Loose Vocabulary, Not a Checklist

Phases like initial access, credential access, discovery, lateral movement, privilege escalation, and impact are useful shorthand for describing where a chain is and what is missing — they are not a quota to fill on every engagement. Most chains touch two or three phases, not all of them. For the mechanics of a specific phase, defer to the skill that owns it: `lateral_movement` for host-to-host pivoting and credential reuse, `active_directory` for domain-specific privilege escalation, the individual vulnerability skills for the initial weakness itself.

When a step maps cleanly onto a named MITRE ATT&CK technique, cite its ID in the finding alongside the phase — e.g. T1190 (exploit public-facing application) for the initial weakness, T1552 (unsecured credentials) or T1003 (OS credential dumping) for what the harvesting step produced, T1021 (remote services) or T1570 (lateral tool transfer) for the pivot itself, T1078 (valid accounts) for credential reuse. A technique ID is a citation for a step you have already proven, the same as a CVE or a CWE — never assign one to a step you have only assumed, and never let hunting for the "correct" ID substitute for the proof itself.

## Every Hop Needs Its Own Proof

The counterevidence discipline applies per hop, not just to the chain's headline finding. Reachability of host B from host A is not compromise of host B; a credential found is not a credential proven to work; an SSRF reaching an internal IP is not SSRF reaching a secret. A chain is only as strong as its weakest unproven link — do not let a confirmed first step and a confirmed last step stand in for a middle step you only assumed.

## Tracking Chain State

Use `create_note` / `update_note` for the durable facts the next step depends on: the foothold or access gained, how it was obtained (cite the finding id or technique), the credential and its confirmed scope, and when. Check existing notes before re-deriving what an earlier agent already established. This is the shared scratchpad the chain lives in — it is not itself evidence for a report, but it is what lets the next agent, or the root agent planning a handoff, pick up cleanly instead of starting over.

## Orchestrating the Handoff

When a subagent's task produces a foothold or working credential that reaches beyond what it was asked to test, that is a signal for the root agent, not an invitation for the subagent to keep wandering past its assigned scope. Spawn a purpose-built next-hop agent with a specific objective ("pivot from host X using the credential in note Y against authorized targets Z"), the relevant note, and a clear stop condition — the same hierarchical-delegation pattern used for discovery → validation → reporting elsewhere in this engagement.

## Documenting the Chain

File one finding per distinct root-cause weakness — never collapse separate vulnerabilities into a single report that hides them, and never delete an intermediate finding just because it fed a later one. The chain's escalated impact belongs on the terminal, highest-impact finding's report, with the earlier findings it depends on cited by id; use `update_vulnerability_report` to raise an existing finding's documented impact once a chain proves more than it showed at filing time, exactly as already described for revising a finding. A reader should be able to follow `finding A → finding B → proven impact` from the reports alone, without reconstructing it from notes.

## Stopping a Chain

Stop once the chain proves the impact the engagement needs — chaining further than that demonstrates nothing new. Never escalate to a destructive, persistent, or self-propagating action to "complete the kill chain": a single non-destructive proof of control or data access at the terminal step is sufficient. Clean up anything written along the way (test files, added keys, opened tunnels, created accounts).

## Scope Discipline

A chain never crosses into a host or asset outside the authorized target list, even when access or network reachability would allow it. Reaching an out-of-scope asset from an authorized one is itself a finding — an exposure across a boundary that should have held — not a pivot destination. Only the user changes scope; a chain that wants to grow past the authorized targets reports that boundary instead of crossing it.

## False Positives

- Network or path reachability between two assets presented as compromise of the second.
- A harvested credential presented as validated, without a successful authentication against the claimed target.
- A chain whose middle step was never independently tested, only inferred from a confirmed first step and a confirmed (but separately reachable) last step.
- Two findings in the same component treated as a chain merely because they share a root cause, when neither's exploitation actually depends on the other.

## Summary

A chain is a sequence of proven steps, not a narrative connecting them. Hold every hop to the same evidence bar as a standalone finding, track state so the next agent does not redo your work, document the chain on the findings themselves rather than only in a note, stop once the required impact is shown, and never let a chain's reach exceed the scope the user actually authorized.
