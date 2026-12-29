<!-- status: done -->
## WEB-TEC-22 · Other CMS {#web-tec-22}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Found via** [recon fingerprint](#web-mth-04) · **Checks** 2

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Product focus.** Tech · misc CMS (Joomla, Magento, Ghost, Strapi, etc.). Benign proof only.

#### 🟠 **P2** Fingerprint → version → CVE
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** An unfamiliar CMS.

1. Fingerprint the CMS and exact version (generator meta, paths, headers, favicon).
2. Map to the vendor's CVE list (admin paths, upload, SQLi).
3. Validate benignly.

~~~~text
PAYLOAD: whatweb / wappalyzer → version → advisory  |  Magento: /magento_version
~~~~

**Confirm:** A CVE applies to the detected version.  
**Escalate:** Per-CVE impact.

#### 🟠 **P2** Default admin paths & creds
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** CMS admin exists.

1. Find the admin path (/administrator, /ghost, /admin).
2. Try ONE documented default cred pair; check setup pages.
3. Confirm access.

~~~~text
PAYLOAD: /administrator (Joomla)  |  /ghost  |  /admin
~~~~

**Confirm:** Admin reachable / default cred works.  
**Escalate:** Admin takeover.
