<!-- status: done -->
## WEB-ACP-03 · Signatures & fingerprints (recognize on sight) {#web-acp-03}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · Token/cookie/blob shapes → what they are → how to attack. Recon aid for [WEB-MTH-04](#web-mth-04) and deserialization ([WEB-SRV-04](#web-srv-04)).

*Appendix — Signatures & Fingerprints · 37 checks. Benign proof only — prove and stop.*

#### 🔴 **P1** eyJ...eyJ...<sig>  (3 dot-separated base64url)
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Where: JWT
2. Decode header/payload; test alg:none, RS→HS confusion, weak-secret crack (jwt_tool/hashcat), kid injection, claim tamper.

**Impact:** Auth bypass / ATO

#### 🔴 **P1** eyJ... with a trailing .<sig>, or '.' prefix (compressed)
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Where: Flask session cookie
2. flask-unsign to crack SECRET_KEY, then forge any user's session.

**Impact:** Session forge / ATO

#### 🔴 **P1** <base64>--<hex>  (split on --)
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Where: Rails signed cookie (_app_session)
2. Recover secret_key_base → forge; Rails Marshal cookie → deser RCE.

**Impact:** Forge session / RCE

#### 🟢 **P4** s:<value>.<sig>  or  s%3A... (cookie)
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Where: Express cookie-signature (connect.sid)
2. Crack the session secret → forge the signed cookie.

**Impact:** Session forge

#### 🔴 **P1** eyJpdiI6... (JSON b64 with iv/value/mac)
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Where: Laravel cookie
2. Needs APP_KEY; leaked key → decrypt/forge, and deserialization RCE (CVE-2018-15133).

**Impact:** Session forge / RCE

#### 🟢 **P4** JSESSIONID / PHPSESSID / ASP.NET_SessionId
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Where: Server session id
2. Test fixation, predictability, no-invalidation-after-logout.

**Impact:** Session hijack

#### 🔴 **P1** gASV... / gAM / raw \x80\x04 or \x80\x03
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Where: Python pickle
2. reduce gadget → RCE; confirm with benign os.system('id').

**Impact:** RCE

#### 🔴 **P1** rO0AB...  (base64)  |  AC ED 00 05 (hex)
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Where: Java serialized object
2. ysoserial: URLDNS for safe OOB detection; a matching gadget chain → RCE.

#### 🔴 **P1** O:4:"User":...  |  a:2:{...}
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Where: PHP serialized
2. Object injection via magic methods; phpggc for framework gadget chains.

**Impact:** Object injection / RCE

#### 🔴 **P1** AAEAAAD/////  (base64)
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Where: .NET BinaryFormatter
2. ysoserial.net (TypeConfuseDelegate etc.) → RCE.

#### 🔴 **P1** __VIEWSTATE=/wEP...  (starts /wE)
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Where: ASP.NET ViewState
2. If MAC off or machineKey leaked → ysoserial.net ViewState → RCE.

#### 🔴 **P1** \x04\x08...  |  base64 'BAh'
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Where: Ruby Marshal
2. Marshal.load gadget → RCE (often via Rails cookie).

#### 🔴 **P1** {"rce":"_$ND_FUNC$_function..."}
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Where: Node node-serialize
2. Immediately-invoked function gadget → RCE.

#### 🟢 **P4** 2a / 2b / 2y​
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Where: bcrypt hash
2. Crack with hashcat -m 3200 (slow); identify work factor.

**Impact:** Credential crack

#### 🟢 **P4** argon2id / argon2i​
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Where: Argon2 hash
2. Modern KDF — note algorithm; crack infeasible at good params.

**Impact:** Hash ID

#### 🔴 **P1** {"rce":"_$
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Invalid equation_function..."}

#### P4
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. 2
2. 𝑎
3. 2a /
4. 𝑏
5. 2b /
6. 𝑦
7. 2y​
8. 𝑟
9. 𝑔
10. 𝑜
11. 𝑛
12. 𝑖
13. 𝑑
14. argon2id /
15. argon2i​
