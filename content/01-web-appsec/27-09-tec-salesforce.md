<!-- status: done -->
## WEB-TEC-09 · Salesforce (Experience/Community Cloud) {#web-tec-09}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Found via** [recon fingerprint](#web-mth-04) · **Checks** 2

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Product focus.** Tech · Salesforce communities. Fingerprint: *.force.com, *.my.salesforce.com, /aura, /s/. Benign proof only.

#### 🔴 **P1** Aura/guest-user object exposure
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** A Salesforce community/site.

1. Use the Aura endpoint to query objects as the guest user (classic misconfig).
2. Pull accessible records via getRecords/getItems controllers.
3. Confirm records your guest role shouldn't see (your own test data first).

~~~~text
PAYLOAD: POST /aura  (message=getRecords, apex controller)  |  /s/sfsites/aura
~~~~

**Confirm:** Guest user reads objects beyond intent.  
**Escalate:** Mass PII exposure (classic Salesforce community leak).

#### 🟠 **P2** Exposed custom objects & fields
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** Aura/REST reachable.

1. Enumerate custom objects (__c) and fields via describe calls.
2. Query sensitive custom objects as guest.
3. Confirm over-broad field-level access.

~~~~text
PAYLOAD: aura describe → Object__c  →  query fields
~~~~

**Confirm:** Sensitive custom objects/fields readable.  
**Escalate:** Data exposure.
