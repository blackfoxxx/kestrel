# AD Internal Network · ADCS ESC Certificate Attack Path Selection

### After getting a foothold in the domain, first determine whether ADCS actually exists in the domain
**Q1**: I just got a shell in the context of a regular domain user and want to use the certificate path for privilege escalation. What should I confirm first?
**A1**: Don't rush to run exploits. First confirm whether an enterprise CA is deployed in the domain. Criterion: whether there are objects under `CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,<domain>` in LDAP; if yes, an enterprise CA exists. Record each CA's `dNSHostName` (CA host) and published templates. If this container is absent, it means there is no enterprise-level ADCS, certificate-based privilege escalation is basically out of the question, and you should switch to another dimension directly.
**Q2**: What if LDAP anonymous or restricted queries cannot retrieve everything?
**A2**: Run Certipy `find` with the current domain credentials. `find -vulnerable -stdout` will pull out the CA, templates, ACLs, EKUs, and flags all at once and label ESC1-16. If there is no Python environment, use `certutil -config - -ping` and `certutil -template` on Windows to figure out the templates.
**Q3**: I only want to confirm whether the CA is online and reachable?
**A3**: Use `certutil -config "CA host\CA name" -ping`, or directly test the CA host's RPC (135/445) and certificate Web endpoints (certsrv, certfnsh.asp). If the CA is offline, all issuance paths are cut off, and you can only consider ESC7 management permissions or ESC8 relay prerequisites.
**Q4**: How do I turn Certipy output into "which ESC to attack next"?
**A4**: Look at the ESC numbers in the vulnerable section and sort by "prerequisites already satisfied, low exploitation complexity": ESC1/ESC4 are usually the most direct, ESC8 requires the ability to trigger machine authentication, and ESC6 depends on the CA's EDITF flag.
**Q5**: This path is blocked — what if the domain has no ADCS at all or all CAs are offline?
**A5**: Switch to orthogonal dimensions: return to the classic AD privilege escalation surface — Kerberoast/AS-REP roast, ACL abuse, Zerologon/PetitPotam+NTLM relay, GPO abuse, delegation (constrained/unconstrained/RBCD). Certificates are only one of many paths; if there is no CA, don't get stuck on it.
**Q6**: Worried the scan is too noisy and will be caught by EDR?
**A6**: Certipy's LDAP queries themselves are very quiet (just normal directory reads); what is actually noisy is the subsequent enroll. You can first do only `find` reconnaissance and offline analysis, determine the single exploitation point, and then act once, reducing unnecessary certificate request logs.

### Determine whether a template is ESC1 (controllable SAN + Client Authentication EKU)
**Q1**: Certipy marked a template as suspected ESC1. How do I confirm it can really be exploited?
**A1**: ESC1 requires three conditions to hold simultaneously: the template EKU includes Client Authentication (or Smart Card Logon / PKINIT / Any Purpose), the template has `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` set (the requester can fill in the SAN themselves), and the current identity has Enroll permission on the template, and the CA does not require Manager Approval or authorized signatures for the request.
**Q2**: Confirmed. How do I exploit it?
**A2**: `certipy req -u me@dom -p pass -ca CA_name -template template -upn administrator@dom` (or `-sid` to specify the target SID). After getting the pfx, run `certipy auth -pfx admin.pfx` to use PKINIT to exchange for a TGT / or directly obtain the NT hash.
**Q3**: When requesting, the SAN is rejected or the UPN I filled in is not included in the certificate?
**A3**: This means the template actually does not have enrollee-supplies-subject enabled, or the CA has the enforced SAN mapping patch applied. Use `-sid` for SID mapping instead, or check whether you should use ESC6 (CA-wide EDITF_ATTRIBUTESUBJECTALTNAME2) rather than template-level.
**Q4**: I set the target account to domain admin, but the ticket returned by auth has no privileges?
**A4**: Check whether the UPN/SID you filled in actually exists and is a privileged account; after PKINIT, if the domain enforces strong certificate mapping (after the 2022 patch), weak mapping will fail, so you need `-sid` with the target object's objectSid for strong mapping.
**Q5**: This template cannot be exploited (requires approval/authorized signature). What should I do?
**A5**: Pivot: find another enrollable template under the same CA; or check whether the template also hits ESC2/ESC3; or switch to ESC4 (if you have write permission on the template, directly modify the configuration to turn it into ESC1).
**Q6**: What if there is not a single enrollee-supplies-subject template in the whole domain?
**A6**: Give up the SAN injection branch and switch to ESC3 (enrollment agent), ESC6 (CA-level SAN), ESC7 (CA management), ESC8 (relay). These do not depend on templates allowing self-supplied SAN.

### Distinguish ESC2 and ESC3 and decide which path to take
**Q1**: I see one template whose EKU is Any Purpose or empty, and another that is Certificate Request Agent. How are they used respectively?
**A1**: EKU Any Purpose (2.5.29.37.0) or no EKU at all = ESC2; the certificate can be used for any purpose, including client authentication, and can directly authenticate similarly to ESC1 (provided you can control the SAN or act as an agent). Certificate Request Agent EKU = ESC3; it cannot directly log in by itself, but can act as an "enrollment agent" to request certificates on behalf of others.
**Q2**: How exactly does ESC3 work in two steps?
**A2**: Step one, use a template with Enrollment Agent EKU to request an agent certificate for yourself; step two, `certipy req ... -template some_client_auth_template -on-behalf-of 'DOM\administrator' -pfx agent.pfx` to request a login-capable certificate on behalf of the administrator.
**Q3**: on-behalf-of is rejected?
**A3**: The target template may have Application Policy restrictions and only accept specific enrollment agents, or the CA restricts the accounts/templates that an Enrollment Agent can act for. Switch target templates, or check the CA's enrollment agent restrictions.
**Q4**: Got a certificate from an ESC2 template but login fails?
**A4**: Any Purpose can authenticate, but if the SAN is not controllable, it only represents yourself. Either it also has a controllable SAN (degenerating into ESC1), or use the ESC2 certificate as an agent certificate (Any Purpose also covers the Certificate Request Agent usage) to perform on-behalf-of.
**Q5**: Both paths are blocked by approval/permissions. What should I do?
**A5**: Pivot: prioritize ESC1 (more direct), then ESC4 (modify template ACL), then ESC7/ESC8. ESC2/ESC3 are more suitable as supplementary paths when you already have enroll permission on a template, rather than first choice.

### When the template itself is writable, go ESC4
**Q1**: Certipy says I have WriteDacl/WriteProperty/GenericAll on a template. How do I monetize this?
**A1**: This is ESC4 — you can modify the template configuration. Idea: temporarily turn a safe template into ESC1 (add the enrollee-supplies-subject flag, set Client Authentication EKU, remove approval and authorized signature requirements, give yourself enroll permission), request an administrator certificate, then change it back to clean up traces.
**Q2**: What tool do I use to modify it?
**A2**: `certipy template -template template -write-default-configuration` (newer Certipy has a one-click way to turn a template into a vulnerable state and save the original configuration for restoration). Or manually modify `msPKI-Certificate-Name-Flag`, `pKIExtendedKeyUsage`, `msPKI-Enrollment-Flag` via LDAP.
**Q3**: I modified it and immediately enrolled, but it says the template has not taken effect?
**A3**: The CA has a template cache, and configuration propagation takes time; wait a while or trigger the CA to reload. Also confirm that you modified the template object in AD and that the CA has published that template.
**Q4**: I only have WriteDacl and not direct WriteProperty?
**A4**: First use WriteDacl to give yourself WriteProperty/GenericAll, then modify the configuration. The essence of ESC4 is "write permission on the template object"; WriteDacl is the universal first hop.
**Q5**: Modifying the template is too dangerous and I don't want to leave traces / am afraid of alerts. What should I do?
**A5**: Pivot to ESC7 (if you also have CA management rights, directly approving your own pending request is cleaner) or directly find an existing ESC1 template. If you must modify it, be sure to record the original `msPKI-*` values and restore them immediately after obtaining the certificate; don't leave the template in a vulnerable state long-term.

### When the CA globally has the SAN extension enabled, go ESC6
**Q1**: There is no enrollee-supplies-subject template, but I suspect there is a hole at the CA level. How do I determine ESC6?
**A1**: Check whether the CA's policy flag contains `EDITF_ATTRIBUTESUBJECTALTNAME2`. `certutil -config "CA\name" -getreg policy\EditFlags` contains that bit, or Certipy find will mark "User Specified SAN: Enabled". If enabled, it means any template request can inject an arbitrary UPN via the SAN attribute.
**Q2**: How is it exploited?
**A2**: Take any enrollable Client Authentication template and include `-upn administrator@dom` in the request. Because the CA globally accepts SAN, even if the template does not allow self-supplied SAN, it will be written into the certificate.
**Q3**: Is ESC6 still effective after the May 2022 patch (KB5014754)?
**A3**: After the patch, the CA enforces strong mapping by default and ignores weak SAN, so ESC6 often fails. If it fails, check whether the CA's `StrongCertificateBindingEnforcement` registry value has been lowered to compatibility mode (1 or 0); if it is still 2, this branch is basically dead.
**Q4**: After ESC6 fails, where do I pivot?
**A4**: Pivot to ESC1 (find template-level self-supplied SAN), ESC7 (CA management), ESC8/ESC11 (relay). ESC6 has a reduced success rate in patched modern domains; don't treat it as the main path.
**Q5**: What permission is needed to modify EDITF so that ESC6 holds?
**A5**: That is already in ESC7 territory — you need the CA's ManageCA permission to enable the EDITF flag with `certutil -setreg` or Certipy. If you have ManageCA, going directly to ESC7 to approve requests is more direct; there is no need to enable ESC6 first.

### When you have the CA's ManageCA/ManageCertificates permission, go ESC7
**Q1**: I found that some account has ManageCA or Manage Certificates permission on the CA (and I can obtain that account). How do I monetize this?
**A1**: ESC7. Two ways to play: first, use ManageCA to enable the CA's EDITF_ATTRIBUTESUBJECTALTNAME2 to create ESC6, then request a certificate with an arbitrary SAN; second, submit a request that will be pending, then use Manage Certificates (Issue permission) to manually approve your own pending request.
**Q2**: What if I only have ManageCA and not Manage Certificates?
**A2**: ManageCA can add the officer (certificate manager) role to yourself, thereby gaining Issue capability; Certipy `ca -add-officer` does exactly this. After obtaining Issue permission, approve your own request.
**Q3**: What is the specific process for approving a pending request?
**A3**: After `certipy req` submits, get the request id and the status is pending, then `certipy ca -issue-request <id>`, and finally `certipy req -retrieve <id>` to retrieve the certificate.
**Q4**: Can I also use ManageCA to enable a vulnerable template that is not published by default?
**A4**: Yes. ManageCA can make the CA publish new templates (`ca -enable-template`). If a SubCA or vulnerable template exists in AD but is not published, after enabling it you can enroll; this is a strong variant of ESC7.
**Q5**: What if permission operations are audited/rolled back?
**A5**: Pivot: every ESC7 action (adding an officer, changing EDITF, publishing a template) writes CA logs. If the environment is strictly monitored, switch to one-shot relay (ESC8/ESC11) or pure template-level ESC1, and touch CA configuration less. Remember to remove the officer role after use.
**Q6**: What if I simply cannot obtain an account with ManageCA?
**A6**: Then the ESC7 prerequisite does not hold; go back to finding an enrollable vulnerable template, or use ESC8 to relay machine account authentication to the CA's HTTP endpoint (no prior CA management permission required).
### ESC8 when the CA's Web Enrollment endpoint is relayable
**Q1**: The CA has the certsrv HTTP/HTTPS enrollment endpoint enabled — how do I exploit it?
**A1**: ESC8 — relay the NTLM authentication of some machine account to the CA's `/certsrv/certfnsh.asp` to request a certificate on its behalf. Classic combo: PetitPotam/PrinterBug forces the DC machine account to authenticate to me, and ntlmrelayx forwards that authentication to the CA Web endpoint to request a machine certificate for the DC.
**Q2**: Which template do I use for the relay?
**A2**: By default use the Machine/DomainController template (machine authentication). `ntlmrelayx -t http://CA/certsrv/certfnsh.asp -smb2support --adcs --template DomainController`. Once you have the DC certificate, do PKINIT to get the DC's TGT, then DCSync.
**Q3**: The endpoint is HTTPS and requires EPA/Channel Binding — what then?
**A3**: If the CA enforces Extended Protection for Authentication, HTTP relay gets blocked by channel binding. Switch to the HTTP (80) endpoint if it's open, or switch to ESC11 (ICPR RPC relay, which goes over RPC instead of HTTP, bypassing HTTP's EPA).
**Q4**: What if the coercion method has been patched?
**A4**: PetitPotam (EfsRpc) is commonly patched — switch to PrinterBug (MS-RPRN), DFSCoerce (MS-DFSNM), ShadowCoerce, or the Coercer tool to cycle through multiple methods. There's always some RPC coercion surface left open. If all else fails, use other actions that trigger authentication (WebDAV, logon scripts).
**Q5**: What if the CA Web endpoint I want to relay to isn't even open?
**A5**: Switch to ESC11: if the CA's ICertPassage RPC interface (ICPR) doesn't enforce RPC encryption/signing, you can relay to RPC instead of HTTP. Or drop the relay branch and go back to template-level ESC1-4.
**Q6**: What if the account I relayed isn't a privileged machine?
**A6**: When coercing, specify that a high-value host (DC, the CA itself, Exchange) authenticates to you, not just any machine. The value of the relay depends on the privileges of the machine being coerced. Choosing the DC machine account = direct path to DCSync.

### Deciding whom to coerce and where to relay
**Q1**: I want to do relay but don't know which machine to force to authenticate to me. How do I choose?
**A1**: Target selection principle: the higher the privileges of the coerced machine, the better (DC machine account → DCSync, CA machine account → can issue certs, Exchange machine account → high ACLs in many domains). The relay landing point depends on what you want — land on ADCS to get a certificate (ESC8/11), land on LDAP for RBCD/shadow credentials, land on SMB for local admin.
**Q2**: Can one coercion feed multiple relay targets at once?
**A2**: ntlmrelayx supports multiple targets, but the same authentication is only consumed once. In practice it's more reliable to figure out which chain you want and coerce in a targeted way, so the authentication doesn't get eaten by the wrong target.
**Q3**: Will a DC coercing itself and relaying to the DC (loopback) get blocked?
**A3**: Modern patches protect against NTLM reflection/loopback, so a DC relaying back to itself mostly fails. That's why relaying to "another" service (CA, another DC, LDAP) is reliable. This is also why ESC8 picks the CA as the relay landing point.
**Q4**: Coercion succeeds but the relay disconnects immediately?
**A4**: Check SMB signing (relay to SMB requires the target not to enforce signing) and LDAP signing/channel binding (relay to LDAP requires them not enforced). ADCS HTTP relay isn't affected by SMB signing, which is why it's often the preferred landing point.
**Q5**: What if all relay surfaces are locked down (SMB signing on, LDAP enforced, ADCS EPA on)?
**A5**: Leave the whole NTLM relay dimension: go the Kerberos route (RBCD requires being able to modify the target machine account's msDS-AllowedToActOnBehalfOf, or shadow credentials to modify msDS-KeyCredentialLink), or the pure-credential route (Kerberoast, cleartext password reuse).

### Troubleshooting PKINIT failure after getting a certificate
**Q1**: I requested a pfx for the target identity, but `certipy auth` fails to get a TGT with KDC_ERR or mapping failure — what now?
**A1**: Most likely the 2022 strong certificate mapping patch. After the domain is upgraded to enforcement mode, the KDC requires the certificate to carry the SID extension (szOID 1.3.6.1.4.1.311.25.2) to accept it. Solution: when requesting the certificate, use `-sid <target objectSid>` to have Certipy embed the SID into the certificate.
**Q2**: The target template won't let me embed a SID — what then?
**A2**: If you're going ESC1 with a self-supplied SAN, `-sid` relies on writing the SAN's URL extension; if the CA rejects it, you may need to allow it on the CA side via ESC6/ESC7, or switch to an allowed mapping method. You can also fall back to Schannel/LDAP authentication instead of Kerberos PKINIT.
**Q3**: PKINIT is completely unusable, but I have a valid certificate?
**A3**: Switch to Schannel: use `certipy auth -pfx x.pfx -ldap-shell` to authenticate via certificate over LDAP over TLS; once you have the LDAP shell you can do shadow credentials, RBCD, add machines, etc., without going through Kerberos PKINIT.
**Q4**: Want to get the NT hash directly from the certificate?
**A4**: After PKINIT gets a TGT, you can extract the account's NT hash via U2U + the NTLM_SUPPLEMENTAL_CREDENTIAL in the PAC (Certipy auth does this automatically). This requires the account to have an NT hash and the KDC to return that structure. Pure managed service accounts may not yield a hash — only tickets.
**Q5**: The certificate is valid but the target account is disabled/password changed?
**A5**: Certificate authentication doesn't depend on the current password, but it does depend on the account being enabled. If the target is disabled, PKINIT fails — switch to a still-enabled privileged target. This is why you prioritize active admins or machine accounts over historical accounts that may be disabled.

### Long certificate validity — use it as a persistence credential
**Q1**: I have an admin certificate — besides using it immediately, how else can I extract value?
**A1**: A certificate is an "offline credential," often valid for 1-2 years or longer, and changing the password doesn't affect it. Treat it as persistence: even if the defenders discover the intrusion and change all passwords, as long as they don't revoke this certificate, you can PKINIT back in anytime. Store the pfx safely offline.
**Q2**: How do I issue myself a long-term certificate without raising alarms?
**A2**: Use an ordinary user template to request a client authentication certificate for yourself (the current account) — this is normal in many domains and rarely alerts. It lets you authenticate even after losing your password, a low-profile user-level persistence (THEFT-style).
**Q3**: I'm worried the certificate gets revoked?
**A3**: Revocation requires an admin to actively revoke it on the CA and wait for CRL updates; most blue teams don't monitor or revoke individual certificates. The risk is a full-table revocation or CA rebuild. To be safe, keep multiple persistence mechanisms (shadow credentials, tickets, passwords) — don't put all eggs in one basket.
**Q4**: Can I forge a certificate to make a Golden Certificate?
**A4**: If you've compromised the CA host itself, you can export the CA private key (`certipy ca -backup` or mimikatz) and use it to offline-sign certificates for any identity = Golden Certificate, without going through the CA online and with no issuance logs. This is the apex persistence of the ADCS attack chain.
**Q5**: What if the CA private key is protected by HSM/TPM and can't be exported?
**A5**: Pivot: if you can't export the private key you can't make a Golden Certificate — settle for a long-term online-issued certificate, or after compromise change the CA config to allow future issuance, or pivot to other domain persistence dimensions like DPAPI/DCSync.

### Machine account shadow credentials (a certificate-adjacent path outside ESC)
**Q1**: I have write permission on some target account's msDS-KeyCredentialLink (GenericWrite/GenericAll) — how does that relate to certificates?
**A1**: This is Shadow Credentials (Whisker/pyWhisker). Write a pair of KeyCredential (public key) into the target's KeyCredentialLink, then use the corresponding private key to PKINIT-authenticate as the target. It's essentially certificate/key authentication too, relying on ADCS having deployed a KDC certificate (PKINIT available), but it doesn't need a vulnerable template.
**Q2**: When do I prefer it over RBCD?
**A2**: When you just need to "become this account" rather than "access some service as it," shadow credentials is more direct and clean (get the TGT and NT hash directly). RBCD needs an extra controlled machine account and lands on a specific service.
**Q3**: After writing, PKINIT reports no suitable KDC certificate?
**A3**: That means the domain hasn't issued a domain controller certificate for PKINIT to the DC, so PKINIT is unavailable and shadow credentials authentication fails. Switch to RBCD (pure Kerberos delegation, no PKINIT needed) or just use the write permission for something else.
**Q4**: The target KeyCredentialLink already has content — I'm afraid of breaking it?
**A4**: Append rather than overwrite; before operating, use the tool to list and back up the original value, and after use remove only the entry you added. Don't wipe the existing ones — it'll cause failure alerts.
**Q5**: I don't have write permission on any high-value account — what now?
**A5**: Go back to finding a source of write permission: ACL attack chains (BloodHound to find GenericWrite/WriteDacl paths), or first use ESC1/relay to get an identity that can modify ACLs, then come back to do shadow credentials.

### Facing a pile of vulnerable templates and not knowing which to hit first
**Q1**: Certipy reports several at once — ESC1/ESC2/ESC3/ESC4 — in what order should I hit them?
**A1**: Ranking criteria: ① whether the prerequisite permission is already satisfied (the ones I can enroll with my current identity rank first); ② directness (ESC1 one-step admin cert > ESC3 two-step > ESC4 requires config change); ③ footprint and risk (prefer ones that don't change CA/template config); ④ whether extra triggering is needed (relay types need coercion, rank later). Overall pick the one "I can complete in one step right now with the least change."
**Q2**: How do I count a template that hits multiple ESCs?
**A2**: The more hits, the looser the config, usually the easier to exploit — but it could also be a honeypot decoy. In real environments, prefer templates that look "business-normal but with an accidental config oversight" over obviously wide-open anomalies.
**Q3**: How do I know whether my current identity has enroll permission on a template?
**A3**: Certipy find parses the enrollment principals in the template ACL, compares them against your groups, and marks "Enrollee." You can also check whether the template's `msPKI-Enrollment`-related ACEs include Authenticated Users / Domain Users / your group.
**Q4**: What if I have enroll permission on none of the templates?
**A4**: Pivot: first laterally obtain an account with enroll permission (most user templates in a domain are open to Domain Users — confirm this first); or go the ESC8/ESC11 relay route that doesn't depend on template enroll permission.
**Q5**: I hit one ESC and got admin — do I still need to care about the others?
**A5**: After getting DA/EA you don't need to hit the remaining ESCs one by one, but they're worth recording for persistence and the report. As a red teamer you should cover "if this one gets blocked, which other one remains," and point out multiple paths in the report to show depth.

### How to bypass when the target template requires Manager Approval
**Q1**: My favorite vulnerable template has `CT_FLAG_PEND_ALL_REQUESTS` (requires manual approval) set, and the request stays pending — what now?
**A1**: Enroll permission alone won't get past approval. Determine whether you also have CA-side Manage Certificates (Issue) permission — if so, approve it yourself (ESC7 play). If not, this template is a dead end; don't just wait.
**Q2**: Can I find an equivalent template that doesn't need approval?
**A2**: Prefer that. The same CA usually has multiple client authentication templates — find one without PEND_ALL_REQUESTS enabled. The approval requirement is a template-level config, so switching templates bypasses it.
**Q3**: What if I have ESC4 (template write permission)?
**A3**: Just turn off the PEND_ALL_REQUESTS bit in `msPKI-Enrollment-Flag`, and requests become auto-issued; restore it after you're done. ESC4 can solve approval, SAN, and EKU restrictions all at once.
**Q4**: Will pending requests be seen by an admin and expose me?
**A4**: Yes. Pending requests show up in the CA management console and may trigger manual review. If you can't approve them yourself, leaving a pile of pending requests actually exposes your intent. Either don't request such templates, or take a path that auto-issues.
**Q5**: What if all available templates require approval?
**A5**: Pivot to ESC6 (CA global SAN — if enabled, use any auto-issuing template), ESC7 (get Issue permission and self-approve), or switch entirely to relay/non-certificate paths. The approval wall is a template-level defense; orthogonally jump to the CA level or a non-template path.
### Judging when a template requires an Authorized Signature
**Q1**: The template has `msPKI-RA-Signature >= 1`, requiring the request to carry a signature with a specific Application Policy — does this block me?
**A1**: This requires that before requesting, you first have a certificate satisfying the specified Application Policy (e.g. Certificate Request Agent) to sign with. If you can first obtain that agent certificate (possibly from ESC3 or another vulnerable template), you can satisfy the signature requirement and proceed with the request.
**Q2**: I don't have a signature certificate that satisfies the policy?
**A2**: Find the template that issues that Application Policy and enroll one. The chain: first attack a vulnerable agent template to get a signature certificate → then use it to sign the request for this target template. This is exactly the combined form of ESC3.
**Q3**: Signature requirement + I have ESC4?
**A3**: ESC4 lets you directly change `msPKI-RA-Signature` to 0, removing the signature requirement. Write permission overrides all template-level constraints.
**Q4**: This chain is too convoluted, and I don't want to assemble a signature — what then?
**A4**: Pivot to other templates that don't require an authorized signature, or to CA-level (ESC6/7) or relay-level (ESC8/11). Authorized signature is a relatively strong template defense; if an easier bypass exists, don't force it.

### Only Schannel/LDAP available, want to use a certificate to gain domain control
**Q1**: The PKINIT environment isn't ideal, but I have a high-privilege certificate and want to operate on AD directly without Kerberos — what do I do?
**A1**: Go Schannel: the certificate can be used for LDAPS client authentication. `certipy auth -pfx x.pfx -ldap-shell`, or use PassTheCert to connect to LDAP directly with the certificate. Once you have an LDAP session, do RBCD, shadow credentials, modify DACLs, add computers, etc.
**Q2**: After connecting with PassTheCert, what's the most powerful thing I can do?
**A2**: If the certificate identity is a DC machine account or an account with high ACLs, you can add RBCD to the DC for your own account, or directly modify the domain object DACL to grant yourself DCSync rights (add DS-Replication-Get-Changes), then secretsdump to pull hashes.
**Q3**: LDAPS requires channel binding, causing certificate authentication to be rejected?
**A3**: Try standard 636/LDAPS and StartTLS; if channel binding is enforced and the implementation doesn't match, fall back to PKINIT (if available). The two certificate authentication channels (Kerberos PKINIT / Schannel LDAP) are complementary — if one is blocked, try the other.
**Q4**: What if neither works?
**A4**: Pivot to non-certificate dimensions: if the certificate identity corresponds to an account, try U2U to recover the NT hash and then go SMB/WMI/password reuse; or convert the certificate's value into persistence and look for another path to escalate first.

### How to squeeze the CA host dry once you've taken it
**Q1**: I've obtained local admin/SYSTEM on the CA server through another path — what ultimate capability does that give me?
**A1**: The CA host = the certificate throne. Export the CA's private key and certificate (`certipy ca -backup -ca name` or mimikatz `crypto::certificates /export`), and use it to offline-issue certificates for any identity and any EKU (golden certificate), completely bypassing online issuance, with no request logs and no vulnerable template needed.
**Q2**: Private key export is denied?
**A2**: The private key may be marked non-exportable or stored in an HSM. mimikatz has a trick to patch CryptoAPI so non-exportable private keys become exportable (`crypto::capi`/`crypto::cng`); HSM-protected ones truly can't be exported, so you can only "borrow" it on the machine to issue online.
**Q3**: How do I use the golden certificate?
**A3**: Use ForgeCert/Certipy forge to sign a certificate for administrator with the CA private key, then PKINIT. Because the signature is valid and chains to a trusted CA, the KDC fully accepts it. This is one of the most stealthy forms of domain persistence; password resets don't invalidate it either.
**Q4**: How is the golden certificate countered?
**A4**: The only hard counter is revoking the CA root/intermediate certificate or rebuilding the PKI — extremely costly, so blue teams usually don't do it. But after the new strong SID mapping requirement was introduced, forged certificates also need to carry the correct SID; just add the target objectSid when forging.
**Q5**: I've taken the CA but only want to use it once temporarily without leaving a backdoor?
**A5**: Then issue one online with an existing template and leave, without backing up the private key (the backup operation itself is logged). Red teams, per rules of engagement, should hold back from leaving the highest-risk backdoor if possible; just record the golden certificate in the report as proof of "reachable capability."

### Exploiting ESC9/ESC10 weak certificate mapping
**Q1**: Certipy reports a template has ESC9 (no security extension) or the environment has ESC10 (weak mapping registry), how do I use these two?
**A1**: ESC9: the template sets `CT_FLAG_NO_SECURITY_EXTENSION`, so the certificate contains no SID extension, and the KDC falls back to UPN-based weak mapping. Combined with your permission to change some account's UPN, change the controlled account's UPN to the target (e.g. administrator), request a certificate, and on authentication it gets mapped to the target. ESC10 is when the CA-side registry downgrades mapping (StrongCertificateBindingEnforcement=0 or CertificateMappingMethods containing weak bits), causing the same kind of weak mapping.
**Q2**: What's the concrete chain for exploiting ESC9?
**A2**: You need to change an account's userPrincipalName (e.g. a machine account you control or a user you have GenericWrite on) to `administrator` (drop the @domain or use the target's sAMAccountName), request a certificate with the ESC9 template, get weakly mapped to the real administrator on PKINIT/Schannel authentication, then change the UPN back to avoid conflicts.
**Q3**: Changing the UPN is denied or conflicts?
**A3**: UPNs must be globally unique; if the target UPN is already taken it will fail. Use the form without a domain suffix (pure sAMAccountName) to bypass uniqueness, or change to a target whose UPN is currently unused. You need write-property permission on that account as a prerequisite.
**Q4**: How do these two relate to the 2022 patches?
**A4**: ESC9/ESC10 are precisely techniques to "bypass strong mapping" — they exploit the gaps where the configuration hasn't fully enforced strong mapping. If the environment strictly enforces strong mapping (enforcement=2 and all templates carry the SID extension), these two branches fail.
**Q5**: After they fail, where do I pivot?
**A5**: Pivot to ESC1 (direct SAN with SID), ESC6/7 (CA-level), relay types. ESC9/10 are specific configuration gaps; if they don't work, go back to the mainstream vulnerable-template path.

### When ESC11 (ICPR RPC relay) comes into play
**Q1**: The CA's HTTP enrollment endpoint is off or has EPA, so ESC8 won't work — how does ESC11 save the day?
**A1**: ESC11 relays to the CA's MS-ICPR RPC interface (the RPC channel for certificate enrollment). Prerequisite: the RPC interface's `IF_ENFORCEENCRYPTICERTREQUEST` is not enabled (i.e. encryption/packet integrity is not enforced). Then you can relay coerced NTLM authentication to RPC to request a certificate, bypassing the HTTP-side restrictions.
**Q2**: What tools to use?
**A2**: ntlmrelayx with ESC11 patch support (the branch with -icpr/rpc-mode) or the relevant certipy module. The flow is the same as ESC8: coerce a high-value machine → relay to CA RPC → get the machine certificate → PKINIT.
**Q3**: What if RPC enforces encryption?
**A3**: Then the ESC11 prerequisite doesn't hold. Go back to ESC8 (if some HTTP endpoint is still open and has no EPA), or abandon relay entirely and go template-level/CA-level.
**Q4**: How do I quickly decide whether to go ESC8 or ESC11?
**A4**: Criteria: HTTP endpoint open and no EPA → ESC8 is more mature; HTTP off or has EPA but RPC doesn't enforce encryption → ESC11. Certipy find's CA section marks "Enforce Encryption for Requests" and Web enrollment status; choose between the two accordingly.

### Before attacking, first distinguish "do I want privilege escalation or lateral movement/persistence"
**Q1**: Facing the ADCS attack surface, how do I set my goal to avoid attacking blindly?
**A1**: First clarify your current objective. To escalate to domain admin: find the ESC (1/3/4/6/7/8) that can issue a high-privilege identity certificate. To move laterally to a certain machine: a certificate identity corresponding to a machine account is enough to PKINIT as that machine. To persist: request a long-term certificate or golden certificate for yourself/a machine. Different goals mean different ESCs and target SANs.
**Q2**: I don't need DA, I just want a specific server?
**A2**: Then request a certificate for that machine account (host$) or go RBCD, rather than always hitting administrator. Choose the minimum sufficient target to reduce noise.
**Q3**: The objective is long-term stealth?
**A3**: Prioritize low-alert operations: use a normal user template to request a long-term certificate for yourself (almost no anomaly), and avoid high-risk CA configuration changes and golden certificates (unless necessary). Record high-risk capabilities as "reachable" rather than actually deploying them.
**Q4**: What if I attack the wrong thing (taking unnecessary high privileges and triggering alerts instead)?
**A4**: Review your path selection: many certificate attack steps write CA logs (requester, template, SAN), and hitting high-value targets is more likely to be caught by threat hunting. Pivot to the minimal path that better fits the objective, and clean up unnecessary pending/issued certificate traces.

### Traces of certificate attacks and evasion
**Q1**: I want to take the certificate path but worry the blue team will catch it from logs — which actions are the loudest?
**A1**: The loudest: certificate request events (Event 4886/4887, including requester and template), SAN inconsistent with the requester's sAMAccountName (the classic ESC1 fingerprint), a large volume or abnormal-template enrolls in a short time, CA configuration changes (EDITF/officer/template publication), and authentication anomalies triggered by coerce.
**Q2**: How do I reduce the ESC1 SAN-inconsistency alert?
**A2**: This is a hard fingerprint and very difficult to fully eliminate. You can choose the target SID mapping method, control request frequency, and use plausible-looking templates; but recognize that mature blue teams specifically monitor "requester ≠ SAN subject." Assess the risk of being caught before deciding whether to take this branch or the stealthier relay/shadow creds.
**Q3**: What traces do relay types leave?
**A3**: Coerce leaves RPC calls on the coerced machine and authentication records to an abnormal host; relaying to the CA leaves a machine certificate request. If the blue team correlates "a machine suddenly requested its own certificate + there was a coerce before," they can pinpoint it. Shorten the window as much as possible and leave immediately after use.
**Q4**: Want to clean up afterward?
**A4**: Cleaning CA logs and Windows event logs requires CA host admin privileges, and clearing logs is itself high-risk (4104/1102). Red teams generally don't force-clean; instead they rely on low-profile path selection and minimal actions to reduce the hit rate, leaving cleanup for when they're sure.
**Q5**: What if the blue team has noticed and is responding?
**A5**: Immediately switch to another persistence foothold (don't rely only on the just-exposed certificate), assess whether that certificate will be revoked, and prepare an orthogonal fallback channel (another identity/another machine's foothold) to avoid being knocked out by a single point being pulled.

### No vulnerable templates in the domain but there is a CA — is there still a chance?
**Q1**: Certipy find reported no vulnerable templates, and the CA has no EDITF hole — is this path dead?
**A1**: Not necessarily. There are branches that don't depend on template configuration: ESC7 (if you can get a CA management-privileged account), ESC8/11 (if the enrollment endpoint can be relayed), golden certificate after taking the CA host, and shadow credentials (as long as PKINIT is available, no vulnerable template needed). Check each of these prerequisites first.
**Q2**: None of these prerequisites are met either?
**A2**: Then the ADCS dimension is temporarily unsolvable; calmly pivot to orthogonal approaches: go back to BloodHound for ACL/delegation paths, Kerberoast, password spraying, lateral movement with existing credentials, vulnerability surface (unpatched EternalBlue/Zerologon/PrintNightmare, etc.).
**Q3**: Could it be that my reconnaissance was incomplete and I missed a template?
**A3**: Find again with a different identity (different users have different visibility into template ACLs); or enumerate directly with `certutil -template` on Windows, which may be more complete. Sometimes a vulnerable template is open to a specific group and only shows up after you obtain that group's membership.
**Q4**: Is it worth continuing to invest in the certificate path?
**A4**: Criteria: if there's already a faster non-certificate escalation path (e.g. an existing Kerberoast weak password), take it first. The certificate path is strong for stealth and persistence, but if it's not working right now, don't sink cost into it; after getting domain control, come back and add ADCS as persistence.

### Landing DCSync after obtaining a certificate identity
**Q1**: I've PKINIT'd as a DC machine account or DA — how do I do DCSync most reliably next?
**A1**: With a TGT, run `secretsdump -k -no-pass DC` or mimikatz `lsadump::dcsync /user:krbtgt`. DC machine accounts have replication rights by default, enough for DCSync. First grab krbtgt to make a golden ticket as ultimate persistence, then grab the target account hashes.
**Q2**: DCSync reports insufficient privileges?
**A2**: Confirm your certificate identity actually has Replicating Directory Changes (All) rights. A normal user certificate won't do; you need DA, a DC machine account, or an object explicitly granted replication rights. If the identity isn't sufficient, go back and pick the right relay/request target.
**Q3**: I only want a single account's hash without making noise?
**A3**: DCSync with a specified single /user is quieter than dumping the whole database, and generates fewer 4662 events. If you want krbtgt, pull only krbtgt; don't dump the entire domain.
**Q4**: DCSync is blocked by monitoring (4662 replication-rights alerts)?
**A4**: Pivot: don't use the replication protocol; instead dump locally on the DC (requires code execution on the DC), or export ntds.dit + system hive offline (volume shadow copy), or use the high privileges you just obtained to grab active credentials via DPAPI/LSASS. DCSync is just one way to get hashes; don't keep banging on a monitored protocol.
### Certificate EKU determines "what it can be used for" — don't grab the wrong tool
**Q1**: I have a certificate but authentication with it fails; I suspect the EKU is wrong. How do I verify?
**A1**: Check the certificate's Extended Key Usage: for domain authentication it must contain one of Client Authentication (1.3.6.1.5.5.7.3.2), Smart Card Logon (1.3.6.1.4.1.311.20.2.2), PKINIT Client Auth (1.3.6.1.5.2.3.4), or Any Purpose. Certificates containing only Server Authentication, Code Signing, EFS, etc. cannot be used for logon.
**Q2**: What can a template with EKU Server Authentication do?
**A2**: It can't do PKINIT logon, but it can be used for MITM/forged TLS servers (e.g. forging LDAPS, internal HTTPS services) or certain attacks that rely on server certificate trust. When choosing a path, don't use it to attempt authentication.
**Q3**: The EKU is Any Purpose or empty?
**A3**: Any Purpose (ESC2) covers client authentication and can be used directly; an entirely empty EKU is treated as equivalent to Any Purpose in many implementations and can also authenticate. These templates are high-value — prioritize them.
**Q4**: Is the certificate path dead if the template only has non-authentication EKUs?
**A4**: For authentication-based privilege escalation, it's the wrong tool. Look for a template containing Client Auth; or if you have ESC4 write access, just add the Client Authentication EKU to the template. When the EKU is wrong, switch templates or modify the template — don't force the wrong tool.

### Session/credential form conversion: certificate ↔ ticket ↔ hash
**Q1**: I have a certificate, but the current tool/lateral technique needs an NT hash or TGT. How do I convert?
**A1**: Certificate → TGT: PKINIT (certipy auth). TGT → NT hash: U2U to extract the NTLM supplemental credential from the PAC (certipy auth outputs the hash automatically). With a hash you can pass-the-hash laterally; with a TGT you can pass-the-ticket. Convert between the three forms as needed — don't get stuck on a single form.
**Q2**: After getting a hash, I want to fall back to cleartext?
**A2**: Hashes are generally irreversible, but you can use pass-the-hash directly, brute-force offline against weak passwords, or request a TGT with the hash and operate from there. Most lateral movement doesn't need cleartext — PtH/PtT suffices.
**Q3**: I only have a ticket but the tool needs ccache/kirbi and the format doesn't match?
**A3**: Use impacket ticketConverter to convert between kirbi (Windows/Rubeus) and ccache (Linux/impacket). Format conversion is a common stumbling block in cross-platform operations — keep conversion tools on hand.
**Q4**: Nothing converts and authentication keeps failing?
**A4**: Go back to the most fundamental criteria: is the target account enabled, is the certificate expired/revoked, is the clock synchronized (Kerberos is time-sensitive; a skew >5 minutes fails outright). Rule out these basics before suspecting advanced mapping issues.

### Machine account quota and "self-created machine accounts" paired with certificates
**Q1**: Many certificate/RBCD chains require me to have a controlled machine account. Can a regular user create one?
**A1**: Check `ms-DS-MachineAccountQuota`, default 10, meaning a regular domain user can add up to 10 computer accounts. Use impacket addcomputer or PowerMad to create one, then use its credentials for RBCD, shadow credentials, or as the "controlled identity" in a relay/certificate chain.
**Q2**: What if the quota is set to 0?
**A2**: You can't create a machine account and the chain breaks. Pivot: find an existing controllable machine account (the host$ of a host you've already taken), or find an identity with CreateChild permission on computer objects, or switch to a branch that doesn't need a machine account (pure ESC1, ESC8 direct relay to DC).
**Q3**: I created a machine account but RBCD setup fails?
**A3**: Setting msDS-AllowedToActOnBehalfOfOtherIdentity requires write permission on the target machine object. If you only created a machine account but have no write permission on the target DC, RBCD to the DC won't work. In that case shadow credentials (modifying the target's KeyCredentialLink, also requiring write permission) or direct certificate request is more suitable.
**Q4**: The whole set doesn't work?
**A4**: It means you lack the core prerequisite of "write permission on the target object." Go back to privilege acquisition: use BloodHound to find who can write to the target, or first escalate via another ESC to obtain an identity that can write, then come back to assemble the machine account chain.

### Judging whether it's "genuinely vulnerable" or a honeypot/decoy template
**Q1**: There's a glaringly wide-open template in the domain (Domain Users can enroll + self-supply SAN + client authentication + no approval). It's so smooth it makes me nervous. How do I judge?
**A1**: Modern blue teams deploy ADCS honeypot templates specifically to catch these "too perfect" ESC1s. Warning signs: suspicious template name, very recent creation time, no corresponding normal business, no historical usage outside Certipy. The criterion isn't whether to attack, but to assess the probability of triggering monitoring.
**Q2**: How do I verify with low risk?
**A2**: First request a certificate for a low-sensitivity target (your own account) to test the waters, and observe for anomalous responses (account disabled, session cut, blue team action), rather than requesting for administrator right away. If it's a honeypot, requesting for DA triggers a high-priority alert immediately.
**Q3**: After confirming it's a honeypot?
**A3**: Avoid it and switch to another certificate path or non-certificate path. At the same time this is itself intelligence: it shows the blue team is monitoring ADCS, so all subsequent certificate operations should be more cautious and minimal.
**Q4**: Can't tell if it's real but time is tight?
**A4**: Weigh the engagement objective: for a competition/assessment where scoring matters, exploit quickly and accept exposure risk; for a real red team where stealth matters, prefer to bypass. Record the decision in the report explaining why you chose/didn't choose that template.

### Boundaries of certificate attacks in cross-domain/cross-forest scenarios
**Q1**: I have DA in a child domain and want to reach the parent domain/forest root via a certificate path. Can certificates cross domains?
**A1**: Enterprise CAs are usually published in the configuration partition, visible to the entire forest, and one CA can serve multiple domains. If a vulnerable template allows requesting certificates for accounts in other domains in the forest (SAN/SID pointing to a parent domain account), you can cross domains. The key is whether the template ACL and CA accept cross-domain SANs.
**Q2**: Want to directly request a certificate for the forest root administrator?
**A2**: You need the CA to trust and process cross-domain identities, and you must be able to inject the target domain's SID (under strong mapping). Child domain DA is usually already enough to hit the forest root via SID History/trust tickets; certificates are one supplementary means.
**Q3**: What about cross-forest (external/forest trust)?
**A3**: Certificate trust doesn't automatically cross forests unless PKI cross-forest trust is explicitly configured. In most cases you can't do certificate paths cross-forest; switch to classic cross-forest techniques (trust accounts, external trust enumeration, SID filtering bypass).
**Q4**: Cross-domain certificate request is rejected?
**A4**: Pivot to the mature in-forest privilege escalation path: child domain DA → forge a cross-domain referral ticket (using krbtgt of child + target SID) to hit the forest root, or SID History injection. When cross-domain certificates are limited, the Kerberos trust path is more universal.

### ESC5 when you have write permission on the CA server object/PKI containers
**Q1**: BloodHound/Certipy indicates that I (or a group I control) have write permission on the CA's computer object, the `pKIEnrollmentService` object, `NTAuthCertificates`, or the `Public Key Services` container. This is ESC5 — how do I monetize it?
**A1**: ESC5 is the ACL surface of the PKI control plane, broader in scope than a single template. Branch decisions: ① can write the CA host computer object → go RBCD or shadow credentials to take the CA host SYSTEM, then export the private key to make a golden certificate; ② can write `NTAuthCertificates` → inject your self-signed malicious CA certificate into trusted NTAuth, making your forged certificates trusted forest-wide; ③ can write `pKIEnrollmentService` → tamper with the CA's published template list. Criterion: Write/GenericAll on PKI-critical objects.
**Q2**: Which of the three branches to prioritize?
**A2**: Prioritize the one that "directly reaches CA host control" (writing the CA computer object), because once you have the CA host everything is possible (online issuance + offline forgery). Writing NTAuthCertificates is stealthier but requires you to generate and inject a CA certificate — a longer chain.
**Q3**: After injecting the malicious CA into NTAuth, certificates still aren't trusted?
**A3**: NTAuth updates need to replicate to each DC, and DCs have a local cache (certutil -enterprise NTAuth), so propagation is delayed; also your forged certificate chain must be correct and carry the SID strong extension. Verify whether replication completed and whether the chain closes.
**Q4**: The ESC5 write permission is too peripheral to assemble a complete chain?
**A4**: Hand it back to BloodHound for global path planning — ESC5 is often one link in a longer ACL chain. If the PKI semantics can't be used, fall back to the general view: what other high-value objects can this write permission write? Don't fixate on certificates; pivot to other ACL monetization like RBCD/DCSync authorization.

### ESC13 when a certificate's issuance policy links to a privileged group
**Q1**: Certipy flags a template with an issuance policy (certificate-issuance policy) OID, and that OID is linked to a privileged AD group via `msDS-OIDToGroupLink`. This is ESC13 — how do I use it?
**A1**: The core of ESC13: when an issuance policy OID is bound to a group (e.g. a high-privilege group) via OIDToGroupLink, any account holding a certificate with that policy "gains" that group's membership in its token after authentication. So as long as you can enroll in this template with the privileged policy, obtaining the certificate and authenticating implicitly elevates you to that group's membership. Criterion: the OID pointed to by the template's `msPKI-Certificate-Policy` has a group link in AD and the group is privileged.
**Q2**: How do I execute the exploit?
**A2**: Enroll in the template with your current identity to get the certificate (no need to self-supply SAN; the subject is still you), then authenticate via PKINIT/Schannel. The KDC/DC adds that privileged group into your PAC based on OIDToGroupLink. You don't need to be an administrator — group membership alone grants access to what that group can access.
**Q3**: The expected group doesn't appear in the token after authentication?
**A3**: Check: whether OIDToGroupLink actually takes effect (requires DC support and a legal group type/scope, usually a Universal group); whether the template's policy OID exactly matches the linked OID; whether you actually have enroll permission on the template. If any doesn't match, the group isn't injected.
**Q4**: ESC13 doesn't work — where to pivot?
**A4**: Pivot to other template-level ESCs (1/2/3/9) or directly find the conventional takeover path for that privileged group (ACL/group member write). ESC13 relies on a specific OID-group binding and is a relatively new and rare configuration; if it doesn't work, return to the mainstream.

### ESC14 when altSecurityIdentities has weak explicit mapping
**Q1**: I find I can write an account's `altSecurityIdentities` attribute (or weak explicit mappings exist in the environment). This is ESC14 — how does it differ from the implicit weak mapping of ESC9/10, and how do I use it?
**A1**: ESC14 targets "explicit certificate mapping": the altSecurityIdentities attribute can explicitly bind a certificate to an account. If you can write this attribute on a target (e.g. administrator), write in the identifier of a certificate you control/issue (e.g. Issuer+Subject, or a weak format like Subject-only/Issuer-only), then authenticate with the corresponding certificate to be mapped to the target. Criterion: write permission on the target's altSecurityIdentities, or weak-format mappings already existing in the environment (X509IssuerSubject/X509SubjectOnly etc., easily forged).
**Q2**: What exactly are weak formats, and why are they dangerous?
**A2**: Strong formats are X509IssuerSerialNumber, X509SKI, X509SHA1PublicKey (bound to a unique certificate); weak formats like X509SubjectOnly, X509IssuerSubject, X509RFC822 (email) can be satisfied by "any certificate matching the Subject/Issuer," so an attacker only needs to obtain a certificate with a matching Subject to impersonate.
**Q3**: I don't have write permission on the target, I just found an existing weak mapping?
**A3**: Then find a way to obtain a certificate satisfying that weak mapping's conditions (Subject/Issuer match suffices, possibly issued via a template allowing custom Subject), and use it to authenticate as the target. The prerequisite is that you can satisfy the weak mapping's matching conditions.
**Q4**: Neither ESC14 prerequisite (write attribute or existing weak mapping) holds?
**A4**: Pivot back to the implicit mapping path ESC9/10 (modify UPN), or directly shadow credentials (modify KeyCredentialLink, also writing a target attribute but with more direct semantics). They all belong to the family of "modify some target attribute to impersonate" — pick the one whose prerequisite is easiest to satisfy.
### When v1 templates allow Application Policy injection, go ESC15/EKUwu
**Q1**: The target is a schema version 1 template (e.g. the default WebServer). I have enroll rights, but its EKU is server authentication so I can't log in — is there still a play?
**A1**: Yes — ESC15/EKUwu (CVE-2024-49019). When processing a CSR, v1 templates carry the Application Policies included in the request straight into the issued certificate. So you can inject the Client Authentication or even Certificate Request Agent application policy into the CSR, giving a certificate that was only meant for server authentication client-auth/proxy capability. Criteria: template schemaVersion=1 and it permits customization (some v1 templates like WebServer are often open to domain users).
**Q2**: How do you execute it?
**A2**: Use a Certipy build (newer version) that supports `-application-policies` to request against that v1 template, injecting the Client Authentication policy to get a certificate you can log in with; if the template also allows a self-supplied SAN, combined with the injection you can impersonate a target UPN just like ESC1. Injecting the Certificate Request Agent policy further degrades into an ESC3 proxy chain.
**Q3**: The injected application policy didn't make it into the certificate, or authentication still fails?
**A3**: Confirm the CA hasn't been patched (after patching, the CA ignores the request-side application policy); confirm you injected the application policy extension rather than a normal EKU extension (the v1 logic consumes the former); confirm whether strong certificate mapping requires a SID (which must be injected as well).
**Q4**: The CA is already patched / there's no controllable v1 template?
**A4**: Pivot to other template-level ESCs or CA-level paths. ESC15 is a relatively new v1 processing flaw and dies once patched — treat it as a supplementary "try one more trick when you hit a v1 template" move, not a primary path.

### Pivoting when Certipy is blocked by EDR or the environment has no Python
**Q1**: I'm on a controlled Windows host and want to attack ADCS, but I can't upload Certipy/impacket or they get killed by EDR instantly — what do I do?
**A1**: Pivot to pure native techniques, using the built-in certutil/certreq/PowerShell PKI module, landing no third-party binaries. Enumeration: `certutil -config - -ping`, `certutil -template`, `Get-CertificateTemplate` (PSPKI module). Requesting: build an INF file, use `certreq -new` to generate the CSR, `certreq -submit -config CA template` to submit. These are legitimate admin tools with a far lower EDR hit rate.
**Q2**: How do you stuff ESC1's self-supplied SAN using native tools?
**A2**: In certreq's INF/CSR, write the `2.5.29.17` (SubjectAltName) extension via the `[Extensions]` section, or on submit use `-attrib "SAN:upn=administrator@dom"` (when the CA allows attribute SAN, i.e. the ESC6 scenario). After getting the certificate, use Rubeus `asktgt /certificate:` to go PKINIT — all native plus a single Rubeus.
**Q3**: Even Rubeus gets blocked?
**A3**: Use PowerShell to call the Windows API directly, or export the pfx via certutil and go through `certutil -MergePFX`, then use the system klist/built-in mechanisms; or exfil the pfx to your own Linux box and authenticate with impacket/Certipy, separating "requesting" and "authenticating" into different environments to evade single-host EDR.
**Q4**: Native tools are also stuck behind application whitelisting/AMSI?
**A4**: Pivot on the execution dimension: switch to a weakly defended controlled host to do the certificate operations, or tunnel/proxy CA communication to your Linux attack box and attack purely remotely (certificate attacks are mostly network protocols — no need to run locally on the target). Tools being blocked is an "execution landing" problem; just change the landing point, don't fight EDR to the death.

### Stealing existing certificates and private keys from a compromised host (THEFT class)
**Q1**: I've taken a host and want to skip requesting new certificates and directly steal the user's/machine's existing certificates — how?
**A1**: The THEFT route, which doesn't trigger CA issuance logs. Sources: ① user/machine certificate stores (`certutil -store My`, mimikatz `crypto::certificates /export`) to export a pfx with the private key; ② DPAPI-protected private keys (in `%APPDATA%\Microsoft\Crypto` and masterkeys, decrypt with SharpDPAPI/mimikatz); ③ machine account certificates exported in the SYSTEM context. Once you steal a certificate that can do client auth, you can PKINIT to impersonate that principal.
**Q2**: The private key is marked non-exportable?
**A2**: Use mimikatz `crypto::capi` / `crypto::cng` to patch CryptoAPI/CNG, turning the non-exportable private key exportable, then export. This requires the certificate to be on the local machine and you to have sufficient privileges (user-level certificates use the user context; machine certificates need SYSTEM).
**Q3**: The certificate exists but the DPAPI masterkey won't decrypt?
**A3**: A user DPAPI masterkey needs the user's password/hash or the domain backup key. Pivot: use the domain DPAPI backup key obtained via DCSync to decrypt any user's masterkey; or export directly in the user's active session under their context to skip decryption.
**Q4**: There's no valuable certificate on this machine at all?
**A4**: Pivot to another host (look for machines where an admin has logged in, or that have certificate-auth applications deployed), or abandon THEFT and go for active requesting (ESC1 etc.). THEFT depends on "the target machine happening to have a valuable certificate" — if not, change machines or change routes.
**Q5**: The stolen certificate is about to expire?
**A5**: Use it within its validity to immediately PKINIT for a TGT / crack the NT hash, converting the short-lived certificate into a more durable credential form (a hash can PtH, a TGT can be renewed), or use the resulting access to request another long-term certificate. The certificate expiring doesn't affect the hash you already extracted.

### Wrap-up: cleanup and handoff of the certificate attack chain
**Q1**: I got to domain control via the certificate route — what should I handle at engagement wrap-up?
**A1**: Inventory the artifacts you created: all certificates requested (record request id/serial number), any template configs you temporarily changed (were they reverted?), any CA officer roles added, machine accounts created, any KeyCredentialLink/RBCD attributes written. Revert each or list them in the report for the defenders to revoke/clean up.
**Q2**: Which must be reverted, and which are left to the blue team?
**A2**: Destructive/persistent ones (changed templates, added officers, created machine accounts, shadow credential entries) should be reverted to avoid leaving hidden risks; list the issued certificates for the other side to revoke. Red team handoff should let defenders fully close every door you opened.
**Q3**: How do you write the certificate route in the report so it's valuable?
**A3**: Spell out exactly which ESC it was, where the prerequisite misconfiguration lies (e.g. a template that enables both self-supplied SAN and client-auth EKU and is open to Domain Users), and remediation advice (tighten template ACLs / disable self-supplied SAN / apply the strong-mapping patch / enable approval / disable CA Web endpoints or add EPA). Give actionable fixes, not just proof that it can be exploited.
**Q4**: If the client asks "how do we defend against the whole ESC class"?
**A4**: Give defense-in-depth advice: regularly self-audit all ESCs with Certipy/PSPKIAudit, minimize template permissions and EKUs, enable Manager Approval, enforce strong certificate mapping (KB5014754 enforcement), add EPA to or disable CA Web/RPC endpoints, monitor 4886/4887 and SAN mismatches, restrict MachineAccountQuota, protect the CA private key (HSM). This narrows the entire selection tree from the root.
