<!-- status: done -->
## WEB-TEC-17 · Firebase {#web-tec-17}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Found via** [recon fingerprint](#web-mth-04) · **Checks** 2

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Product focus.** Tech · Google Firebase. Fingerprint: *.firebaseio.com, firebaseapp.com, firebase config in JS. Benign proof only.

#### 🔴 **P1** Open Realtime DB / Firestore rules
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** App uses Firebase.

1. Pull the Firebase config from JS (apiKey, projectId, databaseURL).
2. Test the RTDB .json endpoint for unauthenticated read (and a benign write).
3. Test Firestore default-open rules.

~~~~text
PAYLOAD: https://<proj>.firebaseio.com/.json   |   Firestore REST read as anon
~~~~

**Confirm:** Anonymous read (or benign write) succeeds.  
**Escalate:** Mass data exposure / tampering.

#### 🟠 **P2** Insecure auth config / signup
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** Firebase Auth enabled.

1. Check if signup is open via the Identity Toolkit API with the leaked apiKey.
2. Test whether new accounts get privileged data.
3. Confirm a benign self-signup.

~~~~text
PAYLOAD: identitytoolkit signUp with leaked apiKey
~~~~

**Confirm:** Open signup / over-privileged accounts.  
**Escalate:** Account abuse.
