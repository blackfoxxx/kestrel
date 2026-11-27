---
title: SMS Bombing and Account Enumeration (Verification Code Surface)
cve: None (business logic)
severity: medium
cvss: 5.3
product: In-house registration/login/password-recovery endpoints
versions: Any
ports: 80, 443
keywords: sms, bombing, enumeration, code brute-force, rate limiting, user enumeration
verified: false
sources: Compiled from public material (business logic / implementation / configuration flaw class, no CVE; see references at end)
---

## Fingerprinting

- `/api/sms/send`, `/api/user/register`, `/api/user/findpwd`, `/api/login` (image/SMS captcha);
- Response message differences: `This phone number is already registered` / `User does not exist` / `Verification code sent`.

## Prerequisites

- No account required (the send endpoint is usually callable anonymously).

## PoC

```http
### 1) Rate limit test: repeated sends from the same number
POST /api/sms/send HTTP/1.1
Content-Type: application/json

{"phone":"13800138000","type":"register"}

### 2) Bypassing rate limits (three common methods)
- Rotate X-Forwarded-For / X-Real-IP (effective when the server counts by IP)
- Phone number variants: +86, spaces, leading zeros, Unicode digits
- Switch type: register / login / findpwd / bind each have independent counters

### 3) Enumeration: response message differences on the registration endpoint
POST /api/user/register {"phone":"13800138000"}  → "already registered"
POST /api/user/register {"phone":"13800138001"}  → "registrable"

### 4) Code brute-force: 4 digits, no attempt limit, no expiration
POST /api/login {"phone":"...","code":"0000"}  → loop up to 9999
```

## Exploitation Steps

1. Test the three rate-limit dimensions: interval per number, total per IP, per device (better if there is a `deviceId`).
2. Test the verification code: length, validity period, max failed attempts, whether it is bound to the phone number (use A's code against B).
3. Enumeration: use message/status code differences to batch-determine number existence (rate-limit + dedupe; sampling alone is sufficient as proof).
4. Chaining: enumerate registered numbers → weak passwords/credential stuffing (such sites often use 6-digit numeric-only passwords) → code brute-force as fallback.
5. Keep only 2-3 requests as evidence; do not paste the number list into the report.

## Remediation and Mitigation (Hardening)

- Put image/behavioral verification (slider) in front; enforce four-dimensional rate limiting by "phone number + IP + device + type", silently dropping over-limit requests.
- Verification code: 6 digits, 5-minute validity, 5-attempt limit, single-use; bind it to the phone number and session.
- Unify response messages across registration/recovery/login ("If the number exists, a code will be sent"); do not leak existence.
- Rate limiting and cost alerts on the SMS channel side (the direct loss from bombing is SMS fees).

## References

- OWASP WSTG-IDNT-04 (Account Enumeration); OWASP Authentication Cheat Sheet.
