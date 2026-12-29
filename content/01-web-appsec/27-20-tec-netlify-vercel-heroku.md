<!-- status: done -->
## WEB-TEC-20 · Netlify / Vercel / Heroku {#web-tec-20}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Found via** [recon fingerprint](#web-mth-04) · **Checks** 2

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Product focus.** Tech · PaaS hosting. Fingerprint: *.netlify.app, *.vercel.app, *.herokuapp.com, platform headers. Benign proof only.

#### 🟠 **P2** Env/secret & function exposure
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** App on a PaaS.

1. Check serverless function endpoints (/api, /.netlify/functions/) for auth gaps and SSRF.
2. Look for env/secrets leaked into the client build or function responses.
3. Confirm leak / unauth function.

~~~~text
PAYLOAD: /.netlify/functions/<fn>   |   /api/<fn>   |   client bundle env
~~~~

**Confirm:** A function is unauth / leaks secrets.  
**Escalate:** Data/compute abuse.

#### 🟠 **P2** Subdomain takeover (dangling)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** A CNAME points at the PaaS.

1. From recon, find CNAMEs to the PaaS with no claimed app.
2. Claim the app name on the PaaS to serve content on the target subdomain.
3. Confirm control with a benign marker page.

~~~~text
PAYLOAD: dig CNAME sub.target → unclaimed *.netlify.app → claim it
~~~~

**Confirm:** You serve content on the target's subdomain.  
**Escalate:** Subdomain takeover → phishing/cookie theft.
