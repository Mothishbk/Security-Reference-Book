<!-- status: done -->
## WEB-TEC-08 · Cloud consoles (AWS/Azure/GCP) {#web-tec-08}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Found via** [recon fingerprint](#web-mth-04) · **Checks** 2

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Product focus.** Tech · leaked cloud creds & exposed console surfaces. Benign proof only — prove identity, don't pillage.

#### 🔴 **P1** Leaked keys → identity check
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** You found a cloud key (JS, git, response, SSRF).

1. Identify the provider (AKIA… = AWS, etc.).
2. Run the single benign identity call to confirm the key is live.
3. STOP at whoami — do not enumerate or touch resources on a real account.

~~~~text
PAYLOAD: aws sts get-caller-identity   |   gcloud auth / curl metadata   |   az account show
~~~~

**Confirm:** The identity call succeeds (key is live).  
**Escalate:** Cloud account access; report the key, don't explore.  
**Note:** Prove validity only; enumeration/resource access is out of scope without permission.

#### 🟠 **P2** Exposed storage & functions
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** App references cloud resources.

1. Test public buckets/blobs (list/read, benign write) — see the Config cloud page.
2. Check exposed Lambda/Cloud Function URLs and their auth.
3. Confirm anonymous access.

~~~~text
PAYLOAD: aws s3 ls s3://BUCKET --no-sign-request   |   function URL without auth
~~~~

**Confirm:** Anonymous read/write or callable function.  
**Escalate:** Data / compute abuse.
