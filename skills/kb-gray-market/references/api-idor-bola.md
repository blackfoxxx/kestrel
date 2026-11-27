---
title: API Broken Access Control / BOLA (Reading Others' Orders, Transactions, Withdrawals)
cve: None (business logic)
severity: high
cvss: 8.1
product: In-house API (common in gambling/agency/payment-processing platforms)
versions: Any
ports: 80, 443
keywords: idor, bola, broken access control, horizontal privilege escalation, orderNo, uid, agent backend
verified: false
sources: Compiled from public sources (business logic / implementation / configuration flaw class, no CVE; references at end of document)
---

## Fingerprint

Endpoints look like (visible from packet capture):

```
/api/user/info?uid=10086        /api/order/detail?orderNo=20241105001
/api/wallet/bill?userId=...     /api/agent/member/list?agentId=...
/api/withdraw/detail?id=...     /api/bet/record?memberId=...
```

Response bodies contain auto-incremented ids, phone numbers, balances, transaction numbers — these fields themselves are the entry point to "someone else's data". On these sites, authorization checks are often implemented on the frontend (menu hiding / button disabling), while the backend only verifies "is logged in".

## Prerequisites

- **Two** regular accounts (A, B; these sites have low registration barriers and often offer trial/demo accounts) — a single account cannot prove broken access control; see "Two-Account Comparison" below.
- Ability to capture your own requests (App via interception proxy + certificate, H5 directly).

## PoC

```http
# Account A's token, requesting account B's resource
GET /api/order/detail?orderNo=20241105001234 HTTP/1.1
Host: target
Authorization: Bearer <A's token>
```

Three verdict tiers: returns others' full data (confirmed) → returns 200 but fields are trimmed (partially confirmed) → 403/404 (not confirmed). **Two-account comparison** is the only reliable evidence.

## Exploitation Steps

1. Place one order each with accounts A and B, capture both requests, and confirm the only parameter difference is the id.
2. A's token + B's id → check whether B's phone number/balance/transaction records can be read; if confirmed, move to high-impact endpoints: withdrawal approval, commission rates, agent hierarchy.
3. Enumeration: `orderNo` is often "date + auto-increment" or 6-10 pure digits; sample with a low-rate script (these sites have device fingerprinting + IP rate limiting, avoid concurrency).
4. Vertical privilege escalation: use a regular account's token against `/api/admin/*`, `/api/agent/*`; many sites only hide menus on the frontend.
5. Evidence: each account's request+response pairs, timestamps; do not bulk-export member data.

## Remediation and Mitigation (Hardening)

- The server should rely on the `uid` in the session/JWT and ignore the `uid` in the request; resource-level authorization (owner check).
- Use UUIDs/signed opaque IDs for order numbers; sequential enumerable IDs are forbidden.
- Return 404/403 uniformly for unauthorized access; avoid "200 + empty object" leaking existence.
- Perform "superior-chain validation" server-side for agent hierarchies; do not accept client-supplied `agentId`.

## References

- OWASP API Security Top 10: API1 BOLA, API5 BFLA.
