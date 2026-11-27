---
title: Fingerprint-to-Vulnerability Matching Workflow
cve: none
severity: info
cvss: 0
product: Methodology
ports: any
keywords: fingerprint, recon, mapping, version
verified: false
sources: Compiled from public materials (business logic / implementation / configuration flaws, no CVE; see references at end)
---

## 1. First Classify the Asset Type (Determines Which Category to Check Later)

| Observation | Asset Type | First Lookup Category |
|---|---|---|
| 7001 / `WebLogic` | Java middleware | `kb-java-deser` |
| `X-Confluence-*` / `X-Jenkins` / `GitLab` | Java Web / CI | `kb-java-web` |
| 8090/8111/8983 with Java stack | Same as above | `kb-java-web` |
| `GlobalProtect` / `Citrix Gateway` / `FortiGate` / `BIG-IP` | Edge device | `kb-edge-device` |
| `/owa/` `/ecp/` `/autodiscover/` | Exchange | `kb-exchange-ad` |
| 445 + domain controller / 88 open | AD | `kb-exchange-ad` |
| `X-Powered-By: PHP` / Drupal / ThinkPHP | PHP site | `kb-web-cms` |
| Low-privilege shell / inside container | Privilege escalation | `kb-linux-priv` |
| 2375 / 6379 / 5432 / 8848 / 6443 / 10250 | Cloud-native and middleware | `kb-cloud-container` |

## 2. Obtain Version (Ordered by Reliability)

1. Self-reported by the application: `/version`, `/api/v1/version`, `X-Jenkins`, `X-OWA-Version`, `X-FEServer`, `X-Generator`, `Server`.
2. Static resource fingerprints: hash of `/static/js/...`, `CHANGELOG.txt`, `/core/CHANGELOG.txt`, `/help`, `/login.action` footer.
3. Error page differences: stack traces triggered by invalid parameters, `Whitelabel Error Page`, `Ignition` page.
4. Port/protocol: `nmap -sV` banner (often inaccurate for in-house middleware, use as reference only).

## 3. Map to Entries

- Use the product name in `name` plus the `versions` range for verification; if the range does not cover it, switch entries or record as "component not seen".
- A single asset may match multiple entries (e.g., Exchange 2019 has ProxyLogon / ProxyShell / 0-day surface simultaneously); sort by **impact × verifiability**.

## 4. Common Misjudgments

- Reverse proxy/gateway rewrites response headers → version appears to be the gateway's.
- Container image version ≠ application version (`Server: nginx` may be backed by Tomcat).
- WAF-returned 403/200 blank pages mistaken for "vulnerability absent"; re-verify with different paths/parameters.
- CDN cache serves a stale value for `/version`.
