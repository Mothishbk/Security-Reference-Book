<!-- status: done -->
## WEB-TEC-12 · AngularJS & Angular {#web-tec-12}

> <span class="tag">`[AdvWebPentestChecklist]`</span> · **Found via** [recon fingerprint](#web-mth-04) · **Checks** 2

> ⚠ **Lab / authorised use only — can modify data, run code, bypass auth, or disrupt service.** Benign proof only; never run in production.

**Product focus.** Tech · Angular(JS). Fingerprint: ng-app, ng-version attr, angular.js. Benign proof only.

#### 🟠 **P2** Client-side template injection (AngularJS sandbox escape)
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** Legacy AngularJS (1.x) reflects input into templates.

1. Inject an Angular expression where input lands in an ng-bound context.
2. Use a version-appropriate sandbox-escape payload (1.6 removed the sandbox).
3. Confirm execution (benign alert).

~~~~text
PAYLOAD: {{constructor.constructor('alert(1)')()}}   |   {{7*7}} to detect
~~~~

**Confirm:** The expression evaluates / escapes to JS.  
**Escalate:** CSTI → XSS.

#### 🟠 **P2** DOM XSS via bindings & bypassSecurityTrust
<span class="tag">`[AdvWebPentestChecklist]`</span>

> **When:** Modern Angular with unsafe APIs.

1. Grep for bypassSecurityTrustHtml/Url/Script and [innerHTML] with user input.
2. Flow user input into the unsafe sink.
3. Confirm XSS.

~~~~text
PAYLOAD: [innerHTML]=userInput   |   bypassSecurityTrustHtml(userInput)
~~~~

**Confirm:** User input executes via an unsafe binding.  
**Escalate:** DOM XSS.
