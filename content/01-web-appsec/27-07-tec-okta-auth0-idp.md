<!-- status: done -->
## WEB-TEC-07 · Okta / Auth0 / IdP {#web-tec-07}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Found via** [recon fingerprint](#web-mth-04) · **Checks** 2

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Product focus.** Tech · identity providers. Fingerprint: *.okta.com, *.auth0.com, /oauth2/, /.well-known/openid-configuration. Benign proof only.

#### 🔴 **P1** Open registration / tenant discovery & policy gaps
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** An IdP fronts the app.

1. Read /.well-known/openid-configuration for endpoints and supported flows.
2. Check self-registration, weak MFA policy, and whether unverified social emails are trusted.
3. Probe redirect_uri/state handling (see OAuth page).

~~~~text
PAYLOAD: /.well-known/openid-configuration   |   /oauth2/default/.well-known/
~~~~

**Confirm:** Weak registration/MFA or a flow gap on the IdP.  
**Escalate:** ATO via the IdP; cross-app SSO abuse.

#### 🟠 **P2** Account/tenant enumeration
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** Login/reset present.

1. Use the IdP's login/reset responses to enumerate users/tenants.
2. Check for org-switch / tenant-id confusion.
3. Confirm distinguishable responses.

~~~~text
PAYLOAD: Okta /api/v1/... user lookups  |  login error diff
~~~~

**Confirm:** Users/tenants enumerable.  
**Escalate:** Targeted attacks.
