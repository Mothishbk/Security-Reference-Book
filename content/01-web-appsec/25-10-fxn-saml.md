<!-- status: done -->
## WEB-FXN-10 · SAML login {#web-fxn-10}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Teaches back to** [WEB-IAM-02](#web-iam-02) · **🔧 Payload bank** [→28](#web-hunt-28) · **Checks** 11 (6×P1, 3×P2)

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Feature focus.** Identity · SAML assertion handling — comprehensive, step-by-step. Benign proof only, on your own IdP/test SP. Tooling: Burp + the SAML Raider extension, base64/XML tooling, your collector.

### Checks (priority order)

#### 🔴 **P1** Signature stripping / not verified
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the SP consumes a SAMLResponse and may not enforce a valid signature.

1. Capture the SAMLResponse POST to the ACS; base64-decode it (SAML Raider decodes inline).
2. Delete the <ds:Signature> element entirely (and any assertion-level one); re-encode and forward.
3. Before sending, edit NameID to the victim/admin.
4. Also try an empty/garbage signature value (tests "present but unchecked").

~~~~text
PAYLOAD: remove <ds:Signature> · set NameID=victim@x.com
~~~~

**Confirm:** an assertion with stripped/invalid signature is accepted and logs you in as the chosen user.  
**Escalate:** impersonate any user → ATO.

#### 🔴 **P1** XML Signature Wrapping (XSW1–8)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the SP validates a signature but reads a different element than the one signed.

1. In SAML Raider, load the signed response and apply each XSW template (1 through 8) in turn.
2. In the injected/forged assertion, set NameID/attributes to your target identity.
3. Forward each variant and watch which one logs you in as the injected identity.

~~~~text
PAYLOAD: SAML Raider → apply XSW#1..8, NameID=victim
~~~~

**Confirm:** the SP authenticates as your injected NameID while the original signature still "validates".  
**Escalate:** ATO / privesc.

#### 🔴 **P1** XXE in the assertion
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the SAML XML is parsed server-side with external entities enabled.

1. Decode the SAMLResponse; add a DOCTYPE with an external entity pointing at your collector.
2. Reference the entity inside a text node (e.g. NameID); re-encode and send.
3. Watch your collector for the OOB callback (benign only).

~~~~text
PAYLOAD: <!DOCTYPE x [<!ENTITY e SYSTEM "http://YOUR-COLLECTOR/x">]> then &e; in a node
~~~~

**Confirm:** an XXE OOB hit arrives from the SP.  
**Escalate:** SSRF / file-read via SAML. OOB only.

#### 🟠 **P2** NameID / attribute injection & comment truncation
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** identity is derived from NameID/attributes and parser vs canonicalization disagree on text nodes.

1. Insert an XML comment inside NameID so the signed/validated value differs from the value the SP consumes.
2. Separately, add/alter an Attribute (role/group) and see if the SP trusts it.

~~~~text
PAYLOAD: NameID: victim@x.com<!---->attacker · add <Attribute Name="role"><AttributeValue>admin</AttributeValue></Attribute>
~~~~

**Confirm:** comment-truncation / attribute injection changes who you are or your role.  
**Escalate:** identity confusion / privesc.

#### 🟠 **P2** Replay / audience / expiry not checked
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** assertions carry Conditions (Audience/NotOnOrAfter) and SubjectConfirmationData (Recipient/InResponseTo).

1. Capture a valid assertion and replay it unchanged (tests one-time use / InResponseTo binding).
2. Replay it after its NotOnOrAfter; send it with a wrong Audience/Recipient.

~~~~text
PAYLOAD: replay the old assertion · tamper Audience/NotOnOrAfter and resend
~~~~

**Confirm:** an old/misaddressed assertion is accepted.  
**Escalate:** replay → ATO.

#### 🟠 **P2** IdP-initiated / unsolicited response
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the SP accepts IdP-initiated SSO (a response with no matching AuthnRequest).

1. POST an unsolicited SAMLResponse straight to the ACS with no prior request/state.
2. If accepted, combine with signature-strip/XSW to forge the identity.

~~~~text
PAYLOAD: POST /acs with an unsolicited SAMLResponse
~~~~

**Confirm:** the SP accepts an unsolicited/forged response.  
**Escalate:** ATO / SSO CSRF.

#### 🟡 **P3** SP metadata / cert confusion
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the SP trusts configurable IdP metadata / signing cert.

1. Check whether you can register or alter IdP metadata, or substitute a signing certificate.
2. If so, self-sign a crafted assertion with your key and see if the SP validates it.

~~~~text
PAYLOAD: swap the IdP signing cert → self-sign an assertion
~~~~

**Confirm:** the SP trusts an attacker-controlled signing key.  
**Escalate:** full SAML forgery.

#### Named exploit chains (standard SAML techniques)
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. HexBrain's disclosed-report corpus is thin on SAML, so these are the standard SAML attack techniques to run, plus the one disclosed config-leak. Observe/recon freely; green-light before any state-changing exploit step, prove benignly, then stop.

#### 🔴 **P1** Signature stripping / unsigned-assertion accepted
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** the SP doesn't enforce that the assertion (or whole Response) is signed.

1. Capture the SAMLResponse; base64-decode it.
2. Remove the <ds:Signature> element (or submit an assertion with none); re-encode and replay.
3. Edit NameID to the victim/admin before replaying.

**Confirm:** the SP accepts the unsigned/modified assertion and logs you in as the chosen user.  
**Impact:** authentication bypass → ATO as any user/admin.

#### 🔴 **P1** XML Signature Wrapping (XSW)
<span class="tag">`[AdvWebPentestChecklist]`</span>

1. Keep the legitimately-signed assertion; inject a second, attacker-crafted assertion wrapping it (try the 8 classic XSW positions, e.g. via SAML Raider).
2. Set the forged assertion's NameID/attributes to the victim/admin.

**Confirm:** signature validates over the original while the SP consumes the injected identity.  
**Impact:** full auth bypass.

#### 🔴 **P1** NameID / attribute manipulation on an unsigned Response
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** only the assertion is signed (or nothing is) but the SP trusts Response-level fields.

1. Rewrite NameID, Attribute (email/role/group) to the target identity.

**Confirm:** you log in with the altered identity.  
**Impact:** impersonation / privesc.
