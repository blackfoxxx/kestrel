# AD Internal Network · Rhythm of Weak Passwords/Password Spraying/Reuse

### After Getting a Foothold: Build a Username Dictionary First or Start Spraying?
**Q1**: I have a low-privilege foothold inside the domain (or can reach LDAP/SMB from outside the domain) and want to move laterally via weak passwords, but I have neither a reliable username list nor a password set. Which do I tackle first?
**A1**: Solve usernames before talking about spraying. Spraying is essentially "a few passwords × a large number of real accounts"; mixing lots of non-existent accounts into the dictionary multiplies lockout risk and noise. Prioritize pulling the full set of domain users from AD itself: if anonymous/low-priv LDAP works, pull sAMAccountName via `(objectClass=user)`; if SMB is available, do RID cycling; if neither works, fall back to OSINT and infer first-initial combinations from email formats.
**Q2**: How do I judge that the dictionary is clean enough to spray?
**A2**: Use Kerberos pre-auth to probe whether each account exists — AS-REQ returns principal unknown for invalid users and pre-auth required for valid users, cleaning the dictionary down to a "confirmed exists" account set. Better to cut from 2000 to 400 and keep it clean.
**Q3**: What else should I grab while pulling users so I don't have to come back?
**A3**: Pull pwdLastSet, userAccountControl, badPwdCount, lastLogon, and description all at once. description often holds initial passwords or handover notes — free pickings with zero lockout risk.
**Q4**: This path fails — LDAP anonymous is off, SMB enumeration is denied, AS probing is blocked. What now?
**A4**: Switch to an orthogonal dimension: stop actively enumerating accounts and instead reverse-engineer from "existing credentials/data." Dig through the foothold host's browser saved passwords, credential managers, hardcoded scripts, shared-drive account sheets, and ticket caches. Once you have one real identity, do authenticated LDAP queries and enumeration becomes smooth instead.
**Q5**: With a clean dictionary, what password do I pick for the first spray?
**A5**: Pick one that "absolutely won't cause a one-shot lockout but has a high hit rate": company name + year, season + year, default initial password patterns. Spray only one password in the first shot, run it across the whole dictionary, verify the rhythm and alert response, then decide whether to speed up.

### Before Spraying, You Must First Probe the Lockout Policy
**Q1**: I have accounts and a password set — can I just throw them at it and spray?
**A1**: No. Blind spraying most easily locks a bunch of real accounts, both exposing you and cutting off later reuse. First get the domain password policy: authenticated `net accounts /domain`, LDAP read of lockoutThreshold/lockoutObservationWindow/lockoutDuration, or read from the GPO default domain policy.
**Q2**: Getting lockoutThreshold=5, observationWindow=30 minutes — what does that mean?
**A2**: Each account is allowed at most 4 failures within any 30-minute sliding window (keep 1 spare for the user's own typos). So spray only 1 password per account per round, wait observationWindow + buffer between rounds, and badPwdCount resets to zero.
**Q3**: What about lockoutThreshold=0?
**A3**: That means no lockout — you can spray freely but still control noise (a 4625 flood triggers alert correlation). Such environments often have low security maturity, so the weak-password hit rate is actually higher.
**Q4**: How do I check in real time how many attempts an account has left before spraying?
**A4**: badPwdCount is counted locally per DC and not replicated immediately. To read it accurately, query the PDC emulator or poll all DCs and take the max. Pointing the spray tool at a single DC keeps the count controllable.
**Q5**: What if I can't probe the lockout policy (insufficient privileges, blocked)?
**A5**: Switch to an "extremely conservative assumption": treat it as threshold=3, window=longest (say several hours), spray only 1–2 passwords per account per day, slow to the point of near-harmlessness. Or change dimension — abandon domain-wide spraying and do targeted reuse only against known non-locking targets (certain service accounts, local accounts).
**Q6**: Are there hidden pitfalls with the observation window?
**A6**: Yes. lockoutDuration=0 means a lock requires manual admin unlock — once locked, it's hard exposure; and some fine-grained password policies (PSO) are stricter for specific groups. First confirm which PSO the target account belongs to; don't use the default policy to extrapolate high-value accounts.

### How to Build a Password Dictionary That Fits This Organization
**Q1**: The generic top-100 weak passwords didn't hit — how do I change the password set next?
**A1**: Move from "generic weak passwords" to "organization-tailored." The core variables are: company name/abbreviation, product name, current season, current year-month, and common suffixes (!, @, 123, #). When a real organization's password policy enforces complexity, people use the least-effort combination of "capitalized first letter + digits + symbol."
**Q2**: Which year should I use?
**A2**: Infer it from the maximum password age. If maxPwdAge=90 days, cover both the current quarter's and previous quarter's years; if pwdLastSet clusters in a certain period, that means a forced password change just happened — bet heavily on the season words after that.
**Q3**: How do I verify my pattern guess is right?
**A3**: Once any one hits, stop immediately and reverse-engineer: this password's structure (root word + digits + symbol position) is very likely an org-wide habit. Generate variant rules from the hit sample instead of continuing to blind-spray.
**Q4**: The complexity policy is strong and none of these hit — what now?
**A4**: Switch dimension to "offline cracking" rather than "online spraying." Go to Kerberoast/AS-REP to get hashes and run masks and rules offline, free of lockout limits; or find a hash dump. Online spraying only suits weak passwords; in strong-policy environments, online spraying is an inefficient dead end.
**Q5**: Is there a shortcut faster than building a dictionary?
**A5**: Yes — look for "already leaked" ones first. Check this organization's historical passwords in public breach databases; people reuse and tweak old passwords (e.g. "old root + old year" evolves into "same root + new year"). Mangling based on real old passwords has an order-of-magnitude higher hit rate than inventing from scratch.

### Spraying Rhythm: How to Run the Whole Dictionary Without Locking Accounts
**Q1**: I want to spray 3 passwords × 500 accounts — how do I schedule it without locking accounts?
**A1**: Batch by "password" rather than by "account": round one sprays P1 across all accounts, wait one observationWindow, round two sprays P2 across all, wait again, round three P3. This way any account's badPwdCount never accumulates more than 1 in the same window.
**Q2**: Should I worry that users are also mistyping passwords along the way?
**A2**: Yes. Leave at least 1 spare per account, i.e. actual sprays per window = threshold − 2. During work hours users mistype more, so the risk window should be even more conservative.
**Q3**: Total spraying time is too long (days) — how do I optimize the rhythm?
**A3**: Don't shorten the window; instead raise the quality of each round — put the 3–4 most likely passwords in the first few rounds, and once there's a hit, switch to lateral movement without running all passwords. Spraying is to get "the first key," not to tally hit rates.
**Q4**: Halfway through, I find some accounts already have high badPwdCount (users are about to lock themselves) — what now?
**A4**: Remove these borderline accounts from the current round, so "your final blow" doesn't lock them and get attributed to you. Instead spray only safe accounts with badPwdCount=0.
**Q5**: The blue team spots the rhythm and DC-side alerts start firing — what now?
**A5**: Stop online spraying immediately and switch to an orthogonal dimension: use already-hit credentials for post-auth reconnaissance, or switch to offline hash extraction like Kerberoast that "looks like normal Kerberos traffic," moving the cracking to an offline space with no 4625 logs.

### Which Auth Surface to Spray: Choosing SMB / LDAP / Kerberos / Web
**Q1**: For the same batch of account passwords, which protocol should I spray?
**A1**: Prefer Kerberos (AS-REQ) spraying: it verifies passwords without establishing a session, failure logs are relatively clean (4771), and it doubles as a user-existence check. SMB (4625) is the noisiest and most likely to trigger alert correlation.
**Q2**: When do I choose SMB/LDAP instead?
**A2**: When you need to immediately verify "what can this credential do" — a successful SMB auth directly tells you whether you can log into that host; a successful LDAP bind means the account can be used for directory queries. Kerberos success only proves the password is right, not that you can log into the target.
**Q3**: The target exposes a Web entry (OWA/self-built portal/VPN) — how do I choose?
**A3**: The Web surface often uses an independent auth stack, sometimes not triggering AD lockout or having its own looser policy — it's the soft spot for spraying. But watch out for smart lockout and MFA. First probe whether this entry connects directly to AD and whether it has a captcha/rate limiting.
**Q4**: I'm not sure which protocol's lockout count is shared — I'm afraid of double-consuming badPwdCount?
**A4**: All protocols in the domain that authenticate via AD share the same badPwdCount. So don't "spray SMB once then Kerberos once with the same password" — that's double consumption. Pick the quietest protocol to spray; don't stack them.
**Q5**: All AD auth surfaces are tightly monitored/rate-limited and can't be sprayed — what now?
**A5**: Switch to auth surfaces "not directly connected to AD": local accounts (SAM, not bound by domain policy), application-native account stores (Jenkins/GitLab/databases/ESXi), network devices. These often reuse the same passwords as domain users, yet are outside the range of AD lockout and logs.

### Discovering Pre-Auth-Disabled Accounts: Trade-offs of AS-REP Roasting
**Q1**: While enumerating userAccountControl, I find some accounts set with DONT_REQ_PREAUTH — how do I use this?
**A1**: This is a free offline cracking entry. Send an AS-REQ directly to such accounts and the DC returns an AS-REP encrypted with a key derived from that user's password — just crack offline, consuming no badPwdCount and requiring no valid credentials.
**Q2**: I don't even have one valid domain account — can I do it?
**A2**: Yes. AS-REP Roasting only needs the account name and the DONT_REQ_PREAUTH flag, no authentication. So even with zero credentials, as long as you can enumerate such account names you can get hashes. This is also why it has a lower bar than Kerberoast.
**Q3**: I got the AS-REP hash but can't crack it — what now?
**A3**: That means the account's password is strong. Don't grind on it — file it away as "come back later when I have a better dictionary." Switch to quantity: roast all pre-auth-disabled accounts across the domain in one go; in bulk there's always a weak one. Hitting one weak-password account is often enough to pry things open.
**Q4**: There isn't a single DONT_REQ_PREAUTH account — this path is dead, what now?
**A4**: Switch to Kerberoast (find SPN accounts), its twin dimension; or if you have a low-priv account, enable DONT_REQ_PREAUTH on a controllable account yourself (needs write permission) to create a roast target — but that's already post-exploitation; at the starting stage, rely on what's already there.
**Q5**: How do I make AS-REP roasting stealthier?
**A5**: Control request frequency, use legitimate account names, and specify encryption types close to the environment's norm. Bulk roasting leaves Kerberos events on the DC — spread out the timing, don't pull hundreds in one second.

### Having a Low-Priv Account: Rhythm of Kerberoasting High-Value SPNs
**Q1**: I already have an ordinary domain account and want to escalate — who do I Kerberoast first?
**A1**: First find all user accounts (non-machine accounts) with registered SPNs, sorted by value: those in Domain Admins/high-priv groups, those whose passwords haven't changed in a long time (old pwdLastSet), and those named like svc_/sql/backup take priority. Old password + high privilege = the most cost-effective offline cracking target.
**Q2**: Why prioritize old pwdLastSet?
**A2**: Service account passwords are rarely changed (afraid of breaking the service), often weak passwords hand-typed at setup time, and never subjected to later-tightened complexity policies. Old account = legacy of weak policy.
**Q3**: Roasted a bunch of TGS hashes — which to run first?
**A3**: Prioritize by encryption type: RC4 (etype 23) is orders of magnitude faster than AES, so run RC4 ones first. If the environment enforces AES, bring targeted GPU and precise masks — don't grind with a generic dictionary.
**Q4**: All SPN hashes fail to crack — what now?
**A4**: Switch dimension: (1) AS-REP Roasting another batch of accounts; (2) use the existing low-priv account to run BloodHound and find non-password escalation paths (ACL abuse, delegation, GPO); (3) targeted Kerberoasting — if you have write-SPN permission on some account, temporarily attach an SPN to a high-priv account and roast it.
**Q5**: I'm afraid Kerberoast gets detected (there are dedicated rules catching mass TGS requests) — what now?
**A5**: Slow down, request TGS only for high-value accounts precisely rather than in bulk, and prefer tickets already in cache. Detection rules mostly watch for "a large number of RC4 TGS requests in a short time" — breaking it into pieces bypasses most threshold alerts.

### Hitting the First Weak Password: Lateral Movement First or Recon First?
**Q1**: I sprayed a hit on an account password — adrenaline's up — do I log into a machine with it first?
**A1**: Recon before acting. Use this credential for authenticated LDAP/BloodHound collection to figure out its groups, which hosts it can log into, whether it has local admin, whether there's delegation. Blindly going for RDP/SMB login may trigger interactive logon alerts, whereas queries are low-noise.
**Q2**: Which questions should recon prioritize answering?
**A2**: Three: who is this account (privilege boundary), where can it reach (reachable hosts/services), and who's the next hop (its shortest path to high-value targets). BloodHound's "shortest path from owned" directly answers the third.
**Q3**: I find this account is extremely low-priv and can't log in anywhere — was it all for nothing?
**A3**: No. A low-priv account's value is as a "trusted identity": it can do full LDAP enumeration, Kerberoast, and read most GPOs and shares. It's the key that turns the domain from a black box into a white box, not a direct login ticket.
**Q4**: If this credential also dead-ends on lateral movement and recon finds no path — what now?
**A4**: Switch to the "credential reuse" dimension: take this password to spray other accounts (people often reuse across accounts), to log into non-domain assets, to crack existing same-name hashes. A real password is the seed for reverse-engineering "the organization's password pattern," worth far more than a single login.
**Q5**: When can I skip recon and go straight to lateral movement?
**A5**: When the hit is itself a high-value account (e.g. sprayed a Domain Admin or local admin), and the time window is tight and the blue team will soon notice — use it directly to land and grab the DC/dump hashes, solidify the gains first, then recon. The rhythm depends on "how big this key is."
### Local Admin Password Reuse Sweep (Check LAPS First)
**Q1**: I dumped a local admin hash/password on one machine—can I use it to sweep the whole network?
**A1**: First determine whether LAPS is deployed. If LAPS is in place, each machine's local admin password is random and independent, so reuse will fail directly—don't waste actions. Quickly check the ms-Mcs-AdmPwd attribute in AD and whether the machine has a LAPS client.
**Q2**: Confirmed there's no LAPS—what's the safest way to validate the scope of reuse?
**A2**: Don't pass-the-hash against the whole network at once (that's the loudest action). First try a small set of machines in the same subnet/OU—machines imaged from the same batch are most likely to share local passwords. A hit indicates "golden image reuse" and can be expanded.
**Q3**: Which identity is most reliable for reuse?
**A3**: Local administrator (RID 500) is not subject to remote UAC restrictions in many environments, so PTH is most reliable. Regular local admin accounts may be blocked from network logon by remote UAC token filtering—watch out for that.
**Q4**: LAPS blocks local password reuse—what then?
**A4**: Pivot dimensions: (1) find accounts/groups with rights to read LAPS passwords (All Extended Rights in the ACL); reading cleartext is faster than cracking; (2) abandon local accounts and pivot to domain account reuse; (3) find old/non-domain machines not covered by LAPS—they're often the stragglers.
**Q5**: After successful reuse and sweeping a swath, what pacing should I watch?
**A5**: Don't get greedy. Every additional login adds a 4624 type-3 log and another chance to be discovered. Be "target-oriented": only log into machines on the path to the objective, not every host by name. Sweeping is a means, not the end.

### Account Locked / Alert Triggered Immediately After Spraying: How to Stop and Pivot
**Q1**: I just sprayed, and within minutes accounts are locked and an alert may have triggered—what now?
**A1**: Immediately stop all online spraying and enter a quiet period. Continuing to spray only accelerates exposure and locks more accounts, drawing investigation. Assess what you've gained: any successful hit, any cached tickets, or any landed sessions that can keep you alive.
**Q2**: What should I do during the quiet period?
**A2**: Switch to activities with "zero new authentication failures": use existing credentials/tickets for offline analysis, digest BloodHound data, and plan the next precise action. Replace noisy brute force with quiet reasoning.
**Q3**: How do I tell whether the alert is automatic lockout or humans already watching me?
**A3**: Look for secondary reactions: whether locked accounts are quickly manually unlocked and password-changed (indicating human intervention), whether your foothold session is cut, whether firewall rules change. If humans are involved, consider persistence and withdrawal rather than continuing the attack.
**Q4**: If even the foothold may be exposed and this weak-password path is completely hot—what then?
**A4**: Pivot to a completely orthogonal initial/lateral movement dimension: switch to a path that doesn't rely on authentication spraying—known exploit exploitation (e.g. MS17-010, printer/certificate services vulnerabilities), phishing for legitimate credentials, or using existing tickets for Kerberos attacks (delegation abuse), avoiding the heavily monitored password authentication surface.
**Q5**: When can I resume spraying?
**A5**: After the observation window passes, confirm there's no human intervention, and you've made the cadence more conservative (change protocol, change source, slow down). When resuming, fire one test shot first rather than going full-scale immediately.

### Blocked by Smart Lockout / MFA / Cloud Conditional Access
**Q1**: I'm spraying the cloud side (e.g. O365/Entra) entry point and find that even correct passwords don't get in, or I get throttled quickly—what's going on?
**A1**: Most likely smart lockout (detects spraying by IP/fingerprint; individual accounts rarely lock but the source is throttled) or MFA/conditional access. Indicators: the same password is fast for some accounts and slow for others, and works again after changing source IP—that's source-based throttling.
**Q2**: How do I deal with smart lockout?
**A2**: Distribute sources (multiple egress IPs/cloud functions), use very low frequency, and match normal login times and geolocation. It watches for "high frequency from anomalous sources"; disguising behavior as distributed normal users significantly reduces triggers.
**Q3**: The password is correct but blocked by MFA—is the credential still useful?
**A3**: Yes. The credential itself passes the first factor and can be used for: legacy protocols/endpoints that don't enforce MFA (legacy auth, e.g. some mail protocols), MFA fatigue (push spam), or as a social engineering pretext. First find which services in the organization are exempt from MFA.
**Q4**: All cloud entry points enforce MFA and legacy auth is disabled—if this path is dead, what then?
**A4**: Pivot back to the internal network/on-prem: the password may be reused on non-MFA internal surfaces (internal SMB/RDP/VPN split tunneling); or pivot to device code phishing, token theft (directly steal already-MFA'd session tokens) to bypass the second factor rather than brute-forcing through.
**Q5**: How do I spray the cloud side without leaving failed-login records on the account itself and avoid users receiving alerts?
**A5**: Prefer endpoints that "can tell whether the password is correct but don't count as a failed login" (certain auth probe interfaces), and control frequency to avoid triggering user-side "unusual sign-in attempt" emails. Reconnaissance to find the quietest endpoint is homework before spraying.

### Cleartext Password Variant Generation: Mangling Rules
**Q1**: I have a set of base words (company name, product, season) but using them directly doesn't hit—how do I expand them into an effective password set?
**A1**: Apply human-habit mangling: capitalize the first letter, append a year to the end, add common symbols (!/@/#), leet substitutions (a→@, o→0, i→1), base word + 123. Complexity policies forcing "uppercase + digits + symbols" actually make password structure predictable.
**Q2**: Variant explosion—hundreds of base words × dozens of rules—can't finish online spraying. What now?
**A2**: For online spraying, use only the top 5–10 highest-frequency rules (capitalized base word + year + ! is almost the default combo). Leave massive variants for offline cracking (run a rules engine against hashes); don't spend the full variant set online consuming badPwdCount.
**Q3**: Beyond generic mangling, which high-frequency structures are easiest to miss?
**A3**: Keyboard walks (qwerty / 1qaz2wsx type), local-language pinyin full spelling or initials, and "word + fixed separator + digits"—structures that satisfy complexity but are easy to remember. Add rules for the target's language/region; don't just apply English habits. If these structural rules still miss, the problem is likely the base words, not the rules—go back and change base word sources.
**Q4**: I've tried all mangling and still no hit—what now?
**A4**: It means the base words are wrong, not the rules. Pivot to "change base word sources": real historical passwords from breach corpora, company-specific jargon/project codenames/internal system names, employee personal info (birthday/employee ID). If the rules are right but base words are wrong, more variants are useless.
**Q5**: Are there counterproductive mangling rules to avoid?
**A5**: Avoid generating variants that obviously violate policy (too short, no symbols)—they're guaranteed to fail and waste counter. First filter variants by the known password policy, and only spray "structurally valid" candidates.

### Hit a Hash but Can't Crack It: Pivot to Pass-the-Hash / Pass-the-Key
**Q1**: I dumped an NTLM hash but offline cracking won't produce cleartext—is it useless?
**A1**: Not useless. The NTLM hash itself can authenticate directly—pass-the-hash. Cleartext is only necessary in "scenarios that need cleartext (e.g. RDP without restricted admin, web forms, cross-protocol reuse)". First figure out whether you actually need cleartext.
**Q2**: When is cleartext required and PTH insufficient?
**A2**: When the target only accepts cleartext authentication surfaces (some application logins), when you want to verify password reuse against non-NTLM systems, or when you need to log in under restricted admin restrictions. Only then is it worth investing compute in cracking.
**Q3**: What if I have an AES key but no hash/cleartext?
**A3**: Pass-the-key / overpass-the-hash—use the AES key to request a TGT via Kerberos, which is stealthier than NTLM PTH (no NTLM authentication, blends into normal Kerberos traffic). This is the only path when the environment disables NTLM.
**Q4**: PTH is also blocked (Credential Guard, NTLM disabled, target doesn't accept this hash)—what then?
**A4**: Pivot to the Kerberos dimension: use credentials/key for overpass-the-hash to get a TGT; or if you can touch KRBTGT, pivot to golden ticket. When the NTLM surface is sealed off, migrate your thinking entirely to the Kerberos surface.
**Q5**: What pacing pitfalls are there when PTHing everywhere with a hash?
**A5**: Don't batch PTH across the whole network—lateral authentication logs will form an obvious attack chain. Use it precisely along the target path, and prefer reusing credentials already in memory/cache to reduce new authentication events.

### description / GPP cpassword / Freebie Passwords on Shared Drives
**Q1**: I don't want to brute force—are there zero-risk places where I can directly read cleartext passwords?
**A1**: There are several classic goldmines: the description and info fields of AD user/computer objects; cpassword in Group Policy Preferences in SYSVOL (fixed key decryptable offline); logon scripts, config files/password sheets/handover docs on shared drives. These trigger no authentication failures at all.
**Q2**: Which to check first?
**A2**: SYSVOL first—any domain user can read it, and cpassword can be decrypted directly with Microsoft's publicly known fixed AES key; it's legacy but still common. At the same time, grep description fields for `"pwd/password/密码/初始"`.
**Q3**: After reading one cleartext password, how do I amplify its value?
**A3**: Treat it as a spraying seed: this password may be reused by the person across multiple accounts, and it reveals the organization's password habit patterns. A service account password leaked from SYSVOL is often still valid and highly privileged.
**Q4**: SYSVOL is clean and description has nothing—what then?
**A4**: Pivot to host-side credential scavenging: browser password stores, credential managers, RDP-saved credentials, connection strings in various config files, PowerShell history, Unattend.xml/sysprep leftovers on the foothold and reachable hosts. Move from "passwords in directories" to "passwords in the filesystem".
**Q5**: How do these cleartext passwords combine with spraying?
**A5**: Merge all scavenged cleartext into a "high-confidence password set" and spray those first—reuse of passwords that actually existed has a far higher hit rate than generated dictionaries, and this batch basically won't waste counter (they are real passwords, just possibly for the wrong account).

### Time Dimension: Approaching Password Expiry / badPwd Reset to Zero After Recent Password Change
**Q1**: I'm watching the pwdLastSet distribution—what spraying opportunities can I mine from timing?
**A1**: Two types: (1) accounts with extremely old pwdLastSet and userAccountControl containing "password never expires"—mostly service accounts, weak passwords and never rotated, top targets; (2) after a recent batch password change, people tend to use current-season new words, so spraying "current season + year" has a high hit rate.
**Q2**: Besides the fixed cadence of "spray once → wait for window", are there lower-risk timing points?
**A2**: Yes. badPwdCount resets to zero not only with observationWindow but also immediately after a successful account login/password change. So pick the period right after the target account successfully logs in to spray—the counter has just been reset with plenty of headroom, lowest risk; conversely, watch accounts whose pwdLastSet shows a recent batch password change and spray "current-season new words" for the highest hit rate.
**Q3**: What use are accounts whose passwords are about to expire?
**A3**: Users with soon-to-expire accounts will change passwords soon, so the old password window is short; but it also means if you hit, use it quickly. Conversely, "password never expires" accounts are long-term assets and can be reused long-term after a hit—prioritize them.
**Q4**: I've exhausted the time-dimension opportunities and still no progress—what then?
**A4**: Pivot to event-driven timing: major HR changes/onboarding season (new accounts use default passwords), system migration periods (temporary accounts, lax policies), holidays (blue team responds slowly, can be slightly more aggressive). Expand "password attribute timing" into "organizational event timing".
**Q5**: How do I avoid pitfalls in the time dimension?
**A5**: Don't spray during peak user activity (real failures mix with your failures, badPwdCount rises fast and locks easily); don't assume all DC counters are synchronized (schedule based on the most conservative single-DC counter).

### Naming and Characteristic Identification of Weak Service Account Passwords
**Q1**: Time is tight—I want to bet directly on the accounts most likely to have weak passwords. How do I lock them down quickly?
**A1**: Filter service accounts by naming and attributes: sAMAccountName with svc/service/sql/backup/task/iis/app prefixes/suffixes, has an SPN, "password never expires", very old pwdLastSet, description mentions a system. These account passwords are typed casually by humans during setup—weak and unchanged for a long time.
**Q2**: Why are service accounts especially worth it?
**A2**: Double value: weak passwords are easy to hit, and they're often granted excessive privileges (during setup, for convenience, given local admin or even domain privileges). One svc account hit often directly gives you admin rights over a swath of machines.
**Q3**: Should service accounts be sprayed online or roasted offline?
**A3**: Prefer offline—they mostly have SPNs; Kerberoast to get hashes and crack offline without consuming badPwdCount or lockout risk. Spraying service accounts online is actually dumb (may be monitored and wastes counter).
**Q4**: The roasted service account hash won't crack—what then?
**A4**: Pivot to the gMSA / delegation dimension: if it's gMSA (password AD-managed, 120-character random), cracking is hopeless, but if you have rights to read msDS-ManagedPassword you can retrieve it directly; or check whether the service account is configured for unconstrained/constrained delegation and go delegation abuse instead of cracking.
**Q5**: How do I expand from one service account?
**A5**: After a hit, immediately look at which hosts/services its registered SPNs point to—that's the asset map it can reach. The same ops team often sets the same/similar passwords for multiple svc accounts; after hitting one, spray the rest using the same pattern.
### The account you sprayed might be a honeypot account — how to identify it
**Q1**: I sprayed and hit an account; login was unusually smooth and the privileges are even absurdly high. Should I be happy?
**A1**: Beware of honeypots. A high-privilege account that is too easy to hit may be bait designed specifically to trigger alerts. Criteria: the account's lastLogon is empty for a long time or suspiciously regular, description is empty/vague, created very recently, has a tempting name (admin/backup) but no actual logon traces, and clean SID history.
**Q2**: How can I further verify before "using" it?
**A2**: Do low-noise checks on the account's logon history, references, and OU membership (honeypots are often placed alone in an OU or have anomalous audit policies). Real high-privilege accounts have rich activity traces and relationships; honeypots are "islands."
**Q3**: How to identify pre-auth-disabled / SPN-bearing decoy accounts (honey)?
**A3**: Modern honeypots often deliberately set DONT_REQ_PREAUTH or attach fake SPNs to lure roasting. If an account's "vulnerable configuration" is too deliberate, its password happens to be weak enough to crack immediately, and it has no real business traces, it is highly suspicious.
**Q4**: I've determined it's a honeypot and this lead is dead — what now?
**A4**: Don't touch it; pivot to accounts with real activity traces. Change "use on hit" to "verify on hit"; shift attention to ordinary high-value accounts with recent lastLogon, real group relationships, and logon host records — those are the safe next hop.
**Q5**: If I really can't tell, what is the lowest-risk way to use it?
**A5**: Use it only for read-only, low-noise actions (LDAP queries); never use it to log in, dump, or escalate privileges. If it is a honeypot, read-only operations trigger the lowest alert level, leaving you room to observe and retreat.

### Cross-trust / cross-forest spray expansion
**Q1**: I've sprayed most of the current domain and found a trust relationship pointing to another domain — how do I continue?
**A1**: First check the trust direction and type (one-way/two-way, intra-forest/inter-forest, whether SID filtering is enabled). Direction determines who can authenticate to whom: if the foreign domain trusts this domain, this domain's accounts may be directly valid on foreign-domain resources. Use existing credentials to enumerate foreign-domain users first, then replicate the spray workflow.
**Q2**: What extra risks does cross-forest spraying have?
**A2**: Each domain has its own lockout policy and monitoring; don't assume it's the same as this domain. Cross-domain authentication failures may leave logs on both sides. Recon the foreign domain's lockout policy again; don't apply this domain's rhythm to the foreign domain.
**Q3**: How does password reuse amplify in cross-trust scenarios?
**A3**: Ops and admins often reuse passwords across domains (the same person manages multiple domains). Take an admin password hit in this domain and spray it directly at same-name/similar accounts in the foreign domain; cross-forest reuse hit rate is surprisingly high.
**Q4**: Trust exists but SID filtering/selective auth blocks the path — what then?
**A4**: Change dimension: (1) find third-party resources trusted by both domains; (2) find cross-domain reused service/admin accounts for authentication instead of relying on trust delegation; (3) if the goal is inter-forest privilege escalation, study paths like trust keys and cross-domain Kerberos (e.g., foreign-domain TGT) instead of brute spraying.
**Q5**: How to decide whether crossing the forest is worth it?
**A5**: See whether the target is in the foreign domain. Red teaming is goal-oriented; don't expand just because you "found a trust" — every domain you cross is a new exposure surface. Cross only when target assets or privilege-escalation paths are clearly on the other side.

### Credential reuse against non-domain assets (DB / network devices / virtualization / CI)
**Q1**: I have several cleartext passwords — where else besides AD can I try them?
**A1**: Try them against all systems that "authenticate independently but where people reuse passwords": databases (sa/root), ESXi/vCenter, network devices (SSH/Web management), Jenkins/GitLab/Harbor, monitoring/bastion hosts, NAS. These often share passwords with domain accounts but are not subject to AD lockout and monitoring.
**Q2**: Which to try first?
**A2**: Try the "high-leverage" ones: virtualization platforms (getting vCenter equals getting all VM disks), CI/CD (getting Jenkins often lets you push code / obtain deployment credentials), bastion hosts (aggregate credentials across the network). One reuse hit may directly bypass the entire AD privilege-escalation chain.
**Q3**: Why are these surfaces better suited to brute force/reuse than AD?
**A3**: Most have no lockout policy, no centralized logging, and weak monitoring. Even if AD is heavily defended, this "shadow infrastructure" is often an unmanaged soft spot, and the probability that admins lazily reuse passwords on these systems is extremely high.
**Q4**: What if all reuse attempts miss?
**A4**: Pivot to default credentials and inherent vulnerabilities of these systems: many devices/middleware have factory-default passwords, anonymous access, and known unauthenticated vulnerabilities. Shift from "reusing known passwords" to "exploiting weak defaults and vulnerabilities" — bypass authentication instead of brute-forcing it.
**Q5**: OPSEC considerations when reusing credentials against non-domain assets?
**A5**: They log little, but once investigated they often leave clear traces (e.g., DB audit, device syslog forwarding). Don't spray in bulk; first recon which ones are unmonitored. After success, prioritize extracting credentials/data inside; get in and out fast, minimize dwell time.

### Hit a low-privilege account but can't move: what can it enumerate?
**Q1**: The account I hit has very low privilege; lateral movement and privilege escalation both failed. What use is this account?
**A1**: Its greatest value is as a "trusted query identity." Use it to fully white-box the domain: all users/groups/trusts/GPOs/ACLs/delegations/SPNs. Run BloodHound in one go, turning "I don't know the path" into "I can see all paths."
**Q2**: Which high-leverage information to query first specifically?
**A2**: Query: (1) the shortest privilege-escalation path from the current account; (2) which accounts are Kerberoastable/AS-REP-roastable; (3) who can modify whom in ACLs (WriteDACL/GenericAll); (4) machines with unconstrained delegation; (5) who has LAPS read permission. These are privilege-escalation entry points that don't depend on the current account's privilege level.
**Q3**: Can a low-privilege account help expand spraying?
**A3**: Yes. With an authenticated identity, user enumeration, password policy, PSO, and badPwdCount reads are all available; spraying upgrades from "blind firing" to "precise, controllable rhythm." It raises both the success rate and safety of spraying.
**Q4**: What if BloodHound shows no reachable paths either?
**A4**: Pivot to the data dimension rather than the privilege dimension: a low-privilege account can read many shares and GPOs; dig through them for passwords/scripts/credentials. Or pivot to "lateral movement to people": are there higher-privilege user tokens in sessions this account can reach (check which machines domain admins have logged on to, use it to land and steal tokens)?
**Q5**: How to avoid exposure when reconnoitering with a low-privilege account?
**A5**: LDAP queries are low-noise by themselves, but BloodHound's full SharpHound collection (especially sessions and ACLs) generates a lot of LDAP/SMB traffic. Collect in batches, avoid peak hours, prioritize only the data categories you need; don't pull everything at once.

### Password policy "complex but short": mask-cracking strategy
**Q1**: I see minimum length is only 8 but complexity is enforced; how to offline-crack most efficiently?
**A1**: Use masks rather than pure dictionaries. 8 characters + the human habit of "start uppercase, end with digits/symbols" makes password entropy far lower than theoretical. Construct masks like ?u?l?l?l?l?d?d?s to cover the vast majority of real passwords, orders of magnitude faster than full keyboard brute force.
**Q2**: How to prioritize masks?
**A2**: Order by human habit from most common: initial uppercase + lowercase word body + 2–4 digits (year) + 1 symbol. Run these "structural masks" first, then pure dictionary+rules, and only last the inefficient incremental brute force.
**Q3**: What if 8 characters doesn't crack and it may be longer?
**A3**: Don't blindly increase length (compute cost rises exponentially). Switch to "dictionary+rules" to cover long passwords — long passwords are mostly concatenated words/phrases; a rule engine combining word roots is more cost-effective than mask brute force. Also go back and confirm whether longer passwords actually exist; don't brute-force a space that doesn't exist.
**Q4**: What if offline cracking lacks compute and you can't wait?
**A4**: Change dimension: (1) narrow the target — crack only the 1–2 highest-value hashes, don't run everything; (2) switch to weaker entry points — look for RC4 rather than AES tickets, look for pre-auth-disabled accounts; (3) abandon cracking entirely; pivot to paths that don't need cleartext, such as PTH/delegation/ACL.
**Q5**: How to feed hits back into masks?
**A5**: For every cleartext cracked, record its mask structure and move that structure to the front — organizational passwords are highly homogeneous; the first few hits will rapidly converge your mask set to the optimum, speeding up subsequent cracking.

### Reuse and cracking rhythm after obtaining a hash dump (NTDS)
**Q1**: I dumped the whole domain's hashes; information overload — what first?
**A1**: Don't rush into full cracking. First do "structural analysis": count accounts with identical NTLM hashes — same hash = same password, immediately revealing password-reuse clusters and shared local/service passwords. This reveals reuse relationships faster than cracking.
**Q2**: Which batch of hashes to crack first?
**A2**: Prioritize high-value accounts (domain admins, key service accounts) and "hashes shared by many accounts" (crack one, own a whole cluster). Don't blindly run the whole database alphabetically; sort by value and reuse degree.
**Q3**: With domain-wide hashes, do you still need to crack cleartext?
**A3**: Mostly no — PTH/silver/golden ticket use hashes directly. Crack cleartext only to: verify cross-system reuse (non-domain assets need cleartext), understand password patterns, or handle NTLM-disabled environments (need AES keys/cleartext for Kerberos). The goal determines whether to spend compute.
**Q4**: How does the rhythm change after obtaining the KRBTGT hash?
**A4**: Pivot to persistence rather than continued cracking — a golden ticket can forge TGTs for any user. But this is already "game over" level; the focus shifts from "offense" to "holding gains + extracting data per objectives," and consider that once blue team detects it, they will double-reset KRBTGT and invalidate you; achieve objectives ASAP.
**Q5**: What if you have the dump but the environment disables NTLM and hashes are unusable?
**A5**: Pivot to Kerberos: use the account's AES key (obtained with the dump) for overpass-the-hash; or use machine accounts/KRBTGT for ticket attacks. Disabling NTLM only closes one door; the Kerberos door opens with the same key material.

### Spray tool selection and OPSEC: slow spray vs distributed
**Q1**: How should I launch spraying to be both effective and hard to catch?
**A1**: The core is not the tool but "authentication characteristics + rate + source." Choose a method that can target a single DC, control intervals, spoof plausible user-agent/workstation names, and use the quietest protocol (Kerberos). Avoid fingerprints of default high-concurrency tools (fixed UA, abnormally fast failure sequences).
**Q2**: How to choose between single-source slow spray and multi-source distributed?
**A2**: From the single-account perspective: any spray is constrained by badPwdCount; distribution cannot bypass lockout (counts aggregate on the DC side). The value of distribution is only against "source-IP-based smart lockout/rate limiting" (mainly cloud side). For internal AD spraying, slow and steady single-source + correct rhythm beats distributed.
**Q3**: How to reduce 4625/4771 alert correlation?
**A3**: Stretch intervals so failures don't cluster, target a single DC to avoid domain-wide counts, align with normal logon hours, and scatter failed accounts (don't spray consecutively in alphabetical order like a scan). Blue-team rules mostly catch "short time, same source, multiple account failures"; break these characteristics.
**Q4**: What if no matter how you tune it, it gets detected?
**A4**: Pivot to the offline dimension: abandon online spraying entirely, switch to Kerberoast/AS-REP and move cracking local, with zero authentication-failure logs. Online spraying is a noisy last resort; go offline whenever possible.
**Q5**: How to control tool landing traces?
**A5**: Use native protocols/in-memory execution as much as possible, minimize disk writes; run spray logic on your own controlled jump host rather than target hosts, reducing the chance of EDR catching cracking tools endpoint-side.

### Weak passwords of machine accounts / pre-created computer accounts
**Q1**: No progress spraying user accounts — are machine accounts an opportunity?
**A1**: Two types: (1) pre-created but not yet domain-joined computer accounts, whose default password often equals the lowercase machine name — a classic weak-password entry; (2) old/manually created machine accounts whose passwords may be weak or never rotated. Look for machine objects with very old pwdLastSet and anomalous userAccountControl.
**Q2**: What use is a machine account hit?
**A2**: A machine account is a valid domain principal, usable for authentication and LDAP queries; if delegation is configured (especially resource-based constrained delegation scenarios), it may be a privilege-escalation springboard. Many recent privilege-escalation chains revolve around machine account identities.
**Q3**: How to tell if it's a pre-created default password?
**A3**: Find machine objects with WORKSTATION_TRUST in userAccountControl but that have never actually logged on (lastLogon empty), and try the sAMAccountName without $ in lowercase as the password. A hit indicates a pre-staged account awaiting installation.
**Q4**: What if the machine account path also fails?
**A4**: Pivot to "creating machine accounts" rather than "guessing existing ones": the default ms-DS-MachineAccountQuota allows ordinary users to add up to 10 machine accounts. Create your own controlled machine account for privilege-escalation paths like RBCD — shift from "guessing weak passwords" to "legitimately creating a principal and abusing it."
**Q5**: What to watch out for when using a machine account identity?
**A5**: Machine account passwords are automatically rotated periodically by the system (default about 30 days); the window for a guessed weak password is limited, so use it quickly after a hit; self-created accounts have controllable passwords and are more stable.

### Mailbox / O365 spraying: combining external and internal
**Q1**: Starting from the external network and still can't get into the internal network — is mailbox spraying worth doing?
**A1**: Yes, it's often the bridge from external to internal. Mailbox/portal accounts often reuse domain passwords; after a hit you can: read mail to mine internal info/more credentials, send internal phishing, find VPN/remote-access configs. First confirm whether mailbox authentication is directly backed by AD and whether MFA is present.
**Q2**: Where do mailbox spray accounts come from?
**A2**: OSINT email format + employee names (LinkedIn/public documents/websites). First validate the email format (test with one known-existing address), then generate in bulk by format. If the format is right, the dictionary is accurate.
**Q3**: After a mailbox hit, how to pivot to the internal network?
**A3**: Look in the mailbox for: VPN/remote-access instructions, initial-password emails from IT, internal system links, address books (to expand spray targets), credentials in attachments. The mailbox is the organization's "password and topology index."
**Q4**: What if the mailbox surface is all MFA, spraying doesn't get in, or you're blocked after getting in?
**A4**: Change dimension: find legacy protocol endpoints that don't enforce MFA; or use the fact that "the password is correct" for targeted phishing/MFA fatigue; or change targets — take the hit password back to the internal surface for reuse (internal often has no MFA). The password being valid matters more than "whether you can log into the mailbox."
**Q5**: How to avoid locking organizational accounts during external spraying and triggering investigation?
**A5**: Cloud side is mostly smart lockout (few locks per account but source-limited); use the aforementioned distributed sources + low frequency + normal hours. And once external spraying locks a real employee account, the employee's ticket will directly bring IT investigation; be conservative.
### Confirming the Privilege Boundary and Logon Scope After a Hit
**Q1**: I've got credentials in hand — how do I quickly figure out what they can actually do, so I don't waste effort?
**A1**: Ask three things first: which groups it belongs to (whoami /groups or LDAP memberOf), which machines it's a local admin on (BloodHound AdminTo), and which logon methods it can use (SMB/WinRM/RDP/SQL). Don't take an account that can only query and repeatedly try RDP with it.
**Q2**: How do I determine whether I can remotely log on to a given host?
**A2**: Probe with low-noise methods first: successful SMB authentication ≠ ability to execute (you need local admin or specific privileges); WinRM requires Remote Management Users; RDP requires Remote Desktop Users and interactive logon allowed. Compare the account's group memberships one by one, then land.
**Q3**: The account looks like it has ordinary privileges — are there hidden exploitable points?
**A3**: Check its ACL permissions (which objects it has write access to), whether it's the owner of some group, whether it can read LAPS/gMSA, and whether delegation is configured. These "lateral permissions" are often worth more than its group identity — they're the real entry point for privilege escalation.
**Q4**: After mapping the privilege boundary, I find I can't go anywhere or change anything — what now?
**A4**: Shift to the "reuse and intelligence" dimension: take this real password/hash and spray it against other accounts and non-domain systems; or use it purely as a reconnaissance identity to map the whole domain and find paths to other owned accounts. This account's "direct capability" is exhausted, but its "password and visibility" are still assets.
**Q5**: How do I avoid triggering alerts while probing the boundary?
**A5**: Determine permissions with queries (LDAP/BloodHound) rather than with "actual logon trial-and-error." The former generates almost no alerts; the latter leaves a logon log on every failure/success. Work out on paper where you can log on first, then only log on where you should.

### Password Spraying With Zero Hits: Diagnosing Whether It's the Wordlist or the Policy
**Q1**: I sprayed seriously for several rounds and got nothing — how do I tell where the problem is?
**A1**: Troubleshoot in layers: (1) do the accounts actually exist (verified via Kerberos probing?); (2) do the authentication requests actually reach and get processed correctly (do they return the expected error?); (3) does the password set fit the organization. First rule out "you're not even hitting the right place," then suspect the passwords.
**Q2**: How do I confirm my spray requests are actually effective?
**A2**: Spray a known-correct credential (even your own low-priv account) through the pipeline — if it's recognized as a success, the pipeline works and the problem is the password set; if even it fails, it's a tool/protocol/network-path issue. Calibrate with a "positive control."
**Q3**: Pipeline confirmed working, accounts real, still zero hits — what does that mean?
**A3**: It means the password set doesn't fit. Pivot to passwords from real sources: historical passwords from breach dumps, cleartext found in SYSVOL/description/files, patterns reverse-engineered from a known password. Stop using generic generated wordlists; switch to "passwords this organization has actually used."
**Q4**: I switched to real passwords and still no hits — what now?
**A4**: Accept that online spraying doesn't suit this environment (strong policy / savvy users) and pivot to a completely orthogonal dimension: vulnerability exploitation, phishing for credentials, offline roast cracking, harvesting stored credentials from already-owned hosts. Don't double down on a dead end — red teams must cut losses and change direction in time.
**Q5**: What's the biggest mistake to avoid on zero hits?
**A5**: Don't treat "no hits" as "no risk" and keep spraying at scale — failures also trigger alerts and lockouts. Zero hits while still being noisy is the worst state: no gain and exposure. Either fix the direction or go quiet and change paths.

### Reverse-Engineering an Organization's Password Patterns From a Single Known Password
**Q1**: I finally got one real password — besides logging in with it, how else can I amplify it?
**A1**: Treat it as a "pattern sample" and reverse-engineer it: break down the root word (company/project/person name), case positions, meaning of digits (year/employee ID/month), symbol positions. Organizational passwords are highly homogeneous — this one sample can generate a targeted wordlist that fits everyone's habits.
**Q2**: Is one sample enough?
**A2**: One gives direction; multiple pin down the pattern. Try to gather 2–3 real passwords from different people (from dumps/reuse hits) and cross-validate the common structure (e.g. all use "CompanyInitial capitalized + year + !") — then the pattern is solid.
**Q3**: What's the most cost-effective way to use the reverse-engineered pattern?
**A3**: Use the generated targeted wordlist offline first (run it against existing hashes) — high hit rate and zero lockout risk; when online is truly needed, spray only the top few variants that best fit the pattern. The value of the pattern is compressing the brute-force space from astronomical to a few dozen candidates.
**Q4**: The reverse-engineered pattern doesn't hit on others — what now?
**A4**: It means the password isn't a domain-wide uniform habit but individual variation. Pivot: abandon "pattern extrapolation" and go for "personal-info targeting" (build a wordlist per high-value target from their birthday/employee ID/interests), or just pivot to non-password paths. The pattern method only works in homogeneous environments.
**Q5**: How do I judge whether this organization is worth doing pattern reverse-engineering on?
**A5**: Look at the similarity between already-hit passwords. If two or three passwords have strikingly consistent structure, that's a strong signal of a uniform habit or uniform initial-password policy — worth digging into; if they're all different, pattern reverse-engineering has low yield, don't waste time.

### Reused Credentials Triggering Logon Alerts: Choosing the Logon Type
**Q1**: I want to use a credential to move laterally but I'm afraid of triggering "anomalous logon" alerts — does the logon method matter?
**A1**: Yes. The logon type determines log characteristics and detection probability. Network logon (type 3, e.g. SMB/PTH) is the most common and low-noise; interactive (2)/RemoteInteractive (10, RDP) is more conspicuous and caches credentials on the target (leaves traces and can be re-stolen). Prefer network-type operations.
**Q2**: Why avoid interactive logon on the target?
**A2**: Two risks: (1) RDP/interactive logon events are more heavily monitored, especially on sensitive hosts; (2) interactive logon leaves your credential in cleartext/hash in the target's LSASS — if the target is already being watched by the blue team, you're handing them your credential. If you can execute remotely, don't log on interactively.
**Q3**: When am I forced to use interactive/RDP?
**A3**: When you need a GUI, or the target only has RDP open, or you need to operate something only available in an interactive session. Then prefer restricted admin mode (no credential caching) and accept higher alert risk — get in and out fast.
**Q4**: What if every logon type triggers alerts?
**A4**: Shift to "using an existing session" rather than "creating a new logon": if a high-priv user already has an active session/token on the target, steal the token/inject into the process — generating no new authentication events at all. Move from "I log in" to "I borrow an identity already inside."
**Q5**: How do I make lateral logons look more like normal behavior?
**A5**: Use the logon path consistent with the account's daily routine (which machine it normally manages from), during its normal working hours, with the protocol it commonly uses. The anomaly is "this account doing something it doesn't normally do" — fitting the baseline beats merely slowing down for evading UEBA.

### Spray Timing Window: Avoiding Working Hours and Time Zones
**Q1**: Besides rate, how do I choose the "timing" of spraying to be safer?
**A1**: Two opposing approaches: (1) fit the baseline — spray during normal working hours so your failures blend into the noise of users' daily typos, inconspicuous; (2) avoid attention — late night/weekends have weak blue-team staffing, but anomalous authentication activity (a sudden burst of logons at an unmanned hour) is actually more conspicuous. In most cases (1) is safer.
**Q2**: What extra benefit is there to spraying during working hours?
**A2**: badPwdCount may reset to zero at any time due to the user's own successful logon, giving you more spraying headroom; and the authentication baseline is high, so a single failure doesn't trigger correlation. The cost is that user typos consume lockout redundancy, so you need to reserve attempts more conservatively.
**Q3**: How do I set the timing window for cross-timezone/global organizations?
**A3**: Spray according to the working hours of the region the target account belongs to, not your own timezone. An account attempting logon at 3 a.m. its local time is a strong anomaly signal. User attributes/OU geographic info help you align timezones.
**Q4**: What if spraying at any time gets caught by time-dimension detection (e.g. "logon at unusual time")?
**A4**: Pivot to methods that don't depend on interactive timing: offline roast/brute-force has no "logon time" dimension; or reuse already-cached tickets at any time (no new authentication is generated within the ticket's validity). Move the attack from "real-time authentication" to the "offline/ticket" space, and time detection becomes ineffective.
**Q5**: Common misconception about timing-window strategy?
**A5**: Thinking "nobody around at midnight is safer" — quite the opposite: behavioral analysis looks at the degree of deviation from baseline, and authentication activity at unmanned hours deviates the most. Unless you've confirmed the environment has no UEBA and relies only on manual staffing, prefer blending into the daytime baseline.

### Reverse-Engineering Account Naming Conventions & Departed/Test Accounts
**Q1**: I want to expand the account dictionary — besides name formats, where else can I dig?
**A1**: After reverse-engineering the naming convention, cover edge accounts: test accounts (test/temp/demo), departed-but-not-deleted accounts, contractor/vendor accounts, generic/shared accounts (reception/scanner/kiosk). These accounts have weak passwords, nobody changes them, and they're often forgotten — a spraying goldmine.
**Q2**: Why are departed accounts worth watching?
**A2**: Departed accounts are often disabled rather than deleted (kept in case something breaks), but sometimes someone forgets to disable them or they get re-enabled soon after. If userAccountControl shows not disabled and lastLogon is very old, it's very likely a live account with a weak password and no monitoring.
**Q3**: What are the characteristics of test/shared accounts?
**A3**: Obvious naming (test/svc/shared), passwords unchanged for years, often set to "password never expires," sometimes temporarily elevated and forgotten to be reverted. These accounts are the "high hit probability × unexpectedly large privileges" combo — prioritize offline roast or targeted spraying.
**Q4**: What if the edge accounts guessed from naming conventions don't exist?
**A4**: Go back to "confirming existence" before spraying: use Kerberos probing to filter out guessed accounts that don't exist — don't waste alerts spraying at imaginary accounts. If you confirm the edge accounts truly don't exist/are disabled, pivot to mainstream real accounts or non-password paths.
**Q5**: How do I prioritize these accounts without raising alarm?
**A5**: Departed/test accounts often have no real person using them, so spraying them won't expose you via "user locked out, files a ticket" — lower risk than spraying active employees. But watch for honeypots — an overly tempting abandoned account may be bait; verify activity traces before acting.

### Landing Method After a Hit: Choosing SMB / WinRM / RDP / WMI
**Q1**: I have credentials with admin rights on a host — which method should I use to land and execute commands?
**A1**: Rank by noise and availability: WMI/SMB (psexec-style) remote execution is common but psexec drops a service and leaves obvious traces; WinRM is relatively clean and many environments treat it as normal ops by default; RDP is the heaviest (interactive + credential caching). Prefer the quietest one that meets the need.
**Q2**: I just want to run a few commands to collect info — which to choose?
**A2**: Choose a method with no dropped service and no interaction: WMI/WinRM remote execution of a single command, leaving no service and caching no credentials. Avoid RDP-ing in just to run one command (heavy and leaves traces). The method should match the purpose's minimum necessity.
**Q3**: What about dumping credentials / memory operations?
**A3**: Do these high-risk actions preferentially when you can control the landing method and cleanup, and be wary of the target's EDR. If you can execute in memory remotely, don't drop tools to disk. Dumping is a high-value, high-risk action — choose the channel that best evades endpoint detection.
**Q4**: What if all remote execution methods are blocked by firewall/EDR?
**A4**: Pivot: (1) change protocol — if 445 is blocked try 5985 (WinRM), try DCOM; (2) change identity — if the current credential doesn't work, switch to an account with rights on that machine; (3) change target — don't force this one, take a path it trusts (delegation, session theft) to take it from the side.
**Q5**: How do I reduce traces after landing?
**A5**: Use native tools (living off the land), execute in memory to minimize disk writes, clean up leftover services/scheduled tasks after use, and be careful not to leave cached credentials on sensitive hosts. The value of credential-based lateral movement is "reusable" — once landing exposes you, subsequent moves are cut off.

### The Entire Weak-Password Path Is Dead: Pivoting to Non-Password Initial/Lateral Dimensions
**Q1**: I've tried spraying, reuse, roast, and offline brute-force and still no breakthrough — should I keep burning effort on passwords?
**A1**: No. Recognize the signals that "the password dimension is exhausted": strong policy, savvy users, tight monitoring, and both wordlists and real passwords tried. Continuing to spray only adds exposure without gain — switch dimensions entirely.
**Q2**: Which orthogonal dimension should I pivot to first?
**A2**: By ROI: (1) known vulnerabilities — unpatched services (e.g. classic SMB/print service/certificate service vulns) that directly give a shell or credentials without touching authentication; (2) ADCS certificate abuse (ESC series) — many environments have misconfigured certificate templates that directly enable privilege escalation, independent of password strength; (3) phishing — obtain a legitimate user's live credential/session.
**Q3**: Why are ADCS/delegation worth more than continuing to spray?
**A3**: They exploit "misconfiguration" rather than "weak passwords," orthogonal to password policy strength. Even if everyone's password is unbreakable, a misconfigured certificate template or unconstrained delegation still leads to domain admin. Strong passwords don't mean correct configuration.
**Q4**: What if the non-password dimension also yields no entry point for a while?
**A4**: Go back to the intelligence dimension to fill gaps: use any existing low-priv identity to fully white-box the domain (collect all ACLs/delegation/trusts/GPOs/certificate templates) and make the attack surface visible. Most "dead ends" are "not seeing the whole picture" — complete the map and new paths often emerge.
**Q5**: How do I judge whether to switch dimensions rather than hold on a bit longer?
**A5**: Set a stop-loss line: if the same dimension yields no new progress for N consecutive rounds while exposure risk accumulates, force a pivot. A red team's efficiency comes from "applying effort in the right dimension," not "applying more effort in the wrong one." The first reaction when stuck should be "switch to an orthogonal face," not "double down on the same face."

### Spray Source IP Blocked / Subnet Isolated — Authentication Can't Reach the DC at All
**Q1**: After a few rounds of spraying, I find authentication requests time out or are rejected, as if the source is blocked — how do I confirm first?
**A1**: First distinguish "account locked" from "source blocked." Signs of a blocked source: all accounts (including a known-correct control credential) uniformly get no response/connection refused, rather than returning authentication failure. Test with a positive control — if even the correct credential can't connect to the DC, the network layer blocked you, not a password problem.
**Q2**: Confirmed source block — how do I restore reachability?
**A2**: Change the egress: re-initiate from another already-controlled internal host as a jump box (internal lateral spraying is best launched from an internal jump box anyway, not directly from your external foothold). Source diversification bypasses single-IP-based blocking, but remember the account lockout counter won't reset because of it.
**Q3**: What if the entire subnet is isolated (NAC/microsegmentation cuts my segment off from the DC)?
**A3**: Pivot to "borrowing a path": find an intermediate host that can reach both you and the DC, and use it as a proxy/forwarder to relay authentication. VLAN isolation often has exceptions on certain jump/ops machines — find the machine that "reaches both sides."
**Q4**: What if I can't find any path that reaches the DC's authentication surface, and this weak-password path is completely severed by the network?
**A4**: Pivot to exploiting authentication material that doesn't depend on direct DC connectivity: use existing hashes/tickets to do local/cached authentication on member hosts reachable within this segment (many operations don't need to hit the DC every time); or pivot to purely offline dimensions (brute-forcing already-dumped hashes, already-roasted tickets), moving the offense from "hitting the DC in real time" to "digesting the loot offline."
**Q5**: After restoring reachability, how do I adjust the tempo to avoid being blocked again?
**A5**: A block means your previous rate/characteristics crossed the line. After restoring, slow down significantly, use legitimate internal jump boxes, and fit the baseline protocol and timing. Treat "can I connect" as a probe of the blue team's tolerance — pull back immediately at the first sign of another block; don't ram into it a second time.
