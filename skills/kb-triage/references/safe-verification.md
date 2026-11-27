---
title: PoC Safety Verification and Forensics Specification
cve: None
severity: info
cvss: 0
product: Methodology
ports: Any
keywords: verification, evidence, safety, cleanup
verified: false
sources: Compiled from public materials (business logic / implementation / configuration flaw class, no CVE; see references at end)
---

## Pre-Authorization (must be stated in the report)

- Target list and time window, who approved it, and to what level (read-only / verification / exploitation).
- Blast radius: single host, single instance, shared database, edge devices (a crash affects the entire chain).

## Tiered Verification Actions (lightest first; use light actions whenever possible)

| Level | Action | Examples |
|---|---|---|
| L1 Read-only | Read version, read config, unauthenticated GET | `/actuator/env`, `redis-cli INFO`, `/nacos/v1/auth/users` |
| L2 Probing | Send harmless payloads and check echo/DNS | `${jndi:dns://token}`, `id` command, DNSLog |
| L3 Exploitation | Write files, reverse connection, add accounts | Write JSP, add admin, load module |
| L4 Persistence | Persistence, lateral movement | Scheduled tasks, Golden Ticket, config changes |

**Stop at L2 by default**, unless authorization explicitly extends to L3/L4.

## Evidence Checklist (keep every item)

- Raw request (full headers and body) + raw response (status code, key echo).
- Timestamp and timezone, source IP, target IP:port.
- Version evidence (one command + output).
- For L3 and above: path and content summary of written files, process tree, reverse connection records, before/after cleanup comparison.

## Self-Protection for High-Risk Actions

- Kernel exploits (nf_tables / overlayfs): test on an identical lab machine first and record panic probability; request a maintenance window before touching production.
- Domain controller related (Zerologon / noPac): **these modify machine accounts or directory attributes**, prepare recovery scripts in advance.
- Edge devices: confirm whether they are in the business path first; policy changes / certificate deletion should be done last.
- Always use one-time listening ports for reverse connections and close them afterward; avoid exposing the attack machine on the target network segment.

## Cleanup Checklist

1. Delete written webshells / scheduled tasks / SUID files / newly added accounts.
2. Restore modified configurations (OAB, `params.resource.loader`, `session.auto_start`, `pipeline.first.*`).
3. Revoke tokens, temporary ServiceAccounts, and API Keys you created.
4. Record cleanup actions and timestamps in the report for client review.
