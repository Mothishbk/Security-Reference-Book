<!-- status: done -->
## WEB-ACP-06 · Bug-library → SRB topic map {#web-acp-06}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · The checklist's 13 by-bug-type sections map onto the SRB chapters below (no content duplicated — follow the link to the chapter that teaches it, plus the payload bank that arms it). Tag-search `tag:AdvWebPentestChecklist` surfaces every imported page.

| Checklist bug type | Sub-topics | SRB chapters & payload bank |
|---|---|---|
| **Configuration & infrastructure** | TLS/headers · exposed admin · exposed files/backups/VCS · cloud storage/metadata · HTTP methods/CORS/infra CVEs | [WEB-SRV-08](#web-srv-08) · [WEB-CLI-04](#web-cli-04) · [misconfig bank](#web-hunt-37) · [cloud bank](#web-hunt-52) |
| **Session management** | lifecycle/fixation · logout/invalidation · cookie scope · remember-me · JWT | [WEB-IAM-01](#web-iam-01) · [WEB-IAM-04](#web-iam-04) · [session bank](#web-hunt-29) · [JWT bank](#web-hunt-40) |
| **Access control (IDOR/privesc/tenancy)** | IDOR read/write · vertical privesc · mass-assignment · multi-tenant isolation | [WEB-IAM-03](#web-iam-03) · [IDOR bank](#web-hunt-21) · [API authz bank](#web-hunt-23) |
| **Input validation & injection** | SQLi · XSS · SSRF · cmd/RCE · SSTI · XXE · traversal/LFI · upload · NoSQL/LDAP/XPath · CRLF/host | [WEB-INJ-01..07](#web-inj-01) · [WEB-SRV-01..06](#web-srv-01) · [WEB-CLI-01](#web-cli-01) · [base payloads](#web-acp-01) |
| **Error handling & cryptography** | verbose errors/debug · sensitive data exposure · weak crypto/tokens/randomness | [WEB-SRV-08](#web-srv-08) · [crypto bank](#web-hunt-42) · [info-disclosure bank](#web-hunt-48) |
| **Business logic** | price/qty tamper · coupon/gift-card · race · workflow/step-order · cart/checkout · deletion/export | [WEB-LOG-01](#web-log-01) · [WEB-LOG-02](#web-log-02) · [logic bank](#web-hunt-41) · [race bank](#web-hunt-53) |
| **Client-side** | CSRF · CORS · postMessage · clickjacking · CSP bypass · proto-pollution/WS/cache/host-header | [WEB-CLI-01..07](#web-cli-01) · [CSRF bank](#web-hunt-57) · [CORS bank](#web-hunt-38) |
| **API & GraphQL** | BOLA/BFLA · mass-assign/excessive data · GraphQL introspection · keys/rate-limits | [WEB-IAM-05](#web-iam-05) · [GraphQL bank](#web-hunt-58) · [API authz bank](#web-hunt-23) |
| **LLM & AI / voice** | direct/indirect prompt injection · system-prompt leak · tool/function abuse · voice/ASR | [WEB-LOG-08](#web-log-08) · [prompt-injection bank](#web-hunt-11) |
| **Account-takeover chains** | reset · email-change/pre-ATO · OAuth/SAML/2FA · IDOR/mass-assign ATO | [WEB-FXN functionality part](#web-part-25) · [WEB-IAM-01](#web-iam-01) · [auth-bypass bank](#web-hunt-24) |
| **WAF / filter evasion** | 83 evasions by class | [WEB-ACP-02 evasions](#web-acp-02) · [WAF bypass bank](#web-hunt-54) |
| **Remote Code Execution (RCE)** | every disclosed route to code execution | [WEB-ACP-04](#web-acp-04) · [WEB-INJ-05](#web-inj-05) · [WEB-SRV-04](#web-srv-04) |
| **Application-level DoS** | single-request resource exhaustion | [WEB-ACP-05](#web-acp-05) · [WEB-LOG-07](#web-log-07) · [ReDoS bank](#web-hunt-50) |

> **Appendices mapped:** *Signatures & fingerprints* → [WEB-ACP-03](#web-acp-03); *Payload library (338 payloads)* → [WEB-ACP-01](#web-acp-01); *WAF evasions (83)* → [WEB-ACP-02](#web-acp-02).