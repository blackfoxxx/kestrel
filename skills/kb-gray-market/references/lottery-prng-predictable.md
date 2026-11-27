---
title: Predictable Draw Results (Weak PRNG / Client-Side Algorithm / Fixed Seed)
cve: None (implementation flaw)
severity: critical
cvss: 9.1
product: In-house lottery / Kuaisan (fast-3) / "28"-style games
versions: Any
ports: 80, 443
keywords: lottery, prng, draw, predictable, seed, fast-3, time lottery
entry: Historical issue statistics + reproduction of frontend JS algorithm
verified: false
sources: Compiled from public sources (business logic class, no CVE)
---

## Fingerprinting

- Endpoints: `/api/lottery/history?issue=`, `/api/lottery/next`, `/api/bet/result`;
- The frontend bundle contains draw computation (`Math.random`, `Math.floor(...*10)`, custom shuffling);
- The server's next-issue endpoint returns `seed`/`hash` or `openTime` that can be used for inference.

## Prerequisites

- Authorized environment; historical issue data is usually publicly retrievable (no login required), **at least 100 issues**.

## PoC

```bash
# 1) Pull history, analyze distribution and adjacent-issue correlation
curl -s 'https://target/api/lottery/history?pageSize=200' > hist.json
python3 - <<'PY'
import json
from math import comb
d=json.load(open("hist.json"))["data"]
nums=[x["result"] for x in d]; n=len(nums)
K=2      # Set the value range per game: big/small bet K=2; fast-3 sum K=14; single-number bet K=10. Do not use sample distinct count as K (it underestimates K and inflates the baseline)
M=int(input("Pre-registered hits M = ")); N=int(input("Total registered predictions N = "))
p0=1/K
p=sum(comb(N,i)*p0**i*(1-p0)**(N-i) for i in range(M, N+1))
print(f"n={n} K={K} M/N={M}/{N} baseline={p0:.3f} p={p:.6f} -> " + ("significant" if p<0.01 else "not significant"))
PY

# 2) Locate the frontend algorithm
npx source-map-explorer app.js.map 2>/dev/null | head
grep -o 'Math\.random[^;]*' app.js | head
```

## Exploitation Steps

1. Take ≥100 historical issues for basic statistics: value range `k`, identical adjacent-issue numbers, correlation with `openTime`.
2. **Random baseline**: under uniform independence, the single-issue hit probability ≈ `1/k`; compare the "prediction hit rate" against `1/k`. Only consider it significant when `n≥100` and the binomial test yields `p<0.01`; do not draw conclusions based on "it looks like".
3. Find the algorithm in frontend JS/sourcemaps; if it uses `Date.now()`, a fixed `seed`, or "next seed = md5(previous + time)", capturing two issues is enough to derive it.
4. **Timing requirement**: register predictions **before the draw** (screenshot/text + timestamp + issue number), then compare against the draw result; post-hoc fitting does not count as evidence.
5. Two verdict tiers:
   - ① The frontend algorithm matches the draw results issue-by-issue exactly (can be hard-judged as `N/N`);
   - ② Pre-registered predictions hit `M/N` significantly above `1/k` (`p<0.01`).
6. Verify with small amounts only in the authorized environment; report states "predictable ⇒ no cap on financial impact", without actually betting to arbitrage.

## Remediation and Mitigation (Hardening)

- Server-side CSPRNG (`crypto.randomInt`) + third-party trusted draw source;
- Commit-reveal: publish `hash(seed)` before the draw and `seed` after, making it verifiable but not predictable;
- Do not ship the algorithm or seed to the frontend; audit issue numbers and results separately.

## References

- OWASP Top 10 A02 Cryptographic Failures; provably fair implementation paradigm.
