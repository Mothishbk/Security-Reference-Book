<!-- status: done -->
## WEB-TEC-18 · Supabase {#web-tec-18}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Found via** [recon fingerprint](#web-mth-04) · **Checks** 2

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Product focus.** Tech · Supabase (Postgres + PostgREST). Fingerprint: *.supabase.co, supabase-js, anon JWT. Benign proof only.

#### 🔴 **P1** Missing Row-Level-Security
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** App uses Supabase.

1. Grab the anon key and REST URL from JS.
2. Query tables via PostgREST with the anon key; if RLS is off, rows return.
3. Confirm reading rows you shouldn't (your own test data first).

~~~~text
PAYLOAD: GET /rest/v1/<table>?select=*   apikey: <anon key>
~~~~

**Confirm:** Tables return rows without RLS.  
**Escalate:** Mass data exposure / writes.

#### 🟠 **P2** Storage buckets & RPC exposure
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** Supabase storage/functions.

1. List public buckets and test object read/write.
2. Call exposed RPC/Edge functions with the anon key.
3. Confirm anonymous access.

~~~~text
PAYLOAD: /storage/v1/object/public/<bucket>/   |   /rest/v1/rpc/<fn>
~~~~

**Confirm:** Anonymous bucket/RPC access.  
**Escalate:** Data / function abuse.
