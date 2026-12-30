<!-- status: done -->
## WEB-WSTG-01 · OWASP WSTG v4.2 — full testing checklist {#web-wstg-01}

> *The complete OWASP Web Security Testing Guide v4.2 checklist — all 97 test cases across 12 categories. The adopted standard for this book ([how we use WSTG](#web-mth-01)). Source: official OWASP WSTG v4.2 checklist spreadsheet.*

**How to use:** work a target category by category; each row is one test with its objective. Track status in your own engagement sheet (template in the [engagement toolkit](#web-mth-03)). Full guide: [owasp.org/www-project-web-security-testing-guide](https://owasp.org/www-project-web-security-testing-guide/).

| # | Category | Tests | Go deeper |
|---|---|---|---|
| 1 | [Information Gathering](#wstg-info) | 10 | [Recon & discovery](#web-mth-04) |
| 2 | [Configuration and Deploy Management Testing](#wstg-conf) | 11 | [Server-side](#web-part-4) |
| 3 | [Identity Management Testing](#wstg-idnt) | 5 | [Identity/Access](#web-iam-01) |
| 4 | [Authentication Testing](#wstg-athn) | 10 | [Authentication](#web-iam-01) |
| 5 | [Authorization Testing](#wstg-athz) | 4 | [Access control / IDOR](#web-iam-03) |
| 6 | [Session Management Testing](#wstg-sess) | 9 | [Identity/Access](#web-iam-01) |
| 7 | [Data Validation Testing](#wstg-inpv) | 19 | [Injection](#web-part-3) |
| 8 | [Error Handling](#wstg-errh) | 2 | [Information disclosure](#web-srv-08) |
| 9 | [Cryptography](#wstg-cryp) | 4 | [Server-side](#web-part-4) |
| 10 | [Business logic Testing](#wstg-busl) | 9 | [Logic](#web-part-7) |
| 11 | [Client Side Testing](#wstg-clnt) | 13 | [Client-side](#web-part-5) |
| 12 | [API Testing](#wstg-apit) | 1 | [API testing](#web-eh-04) |

### Information Gathering (INFO) {#wstg-info}

| WSTG ID | Test | Objective |
|---|---|---|
| `WSTG-INFO-01` | Conduct Search Engine Discovery Reconnaissance for Information Leakage | Identify what sensitive design and configuration information of the application, system, or organization is exposed directly (on the organization's we… |
| `WSTG-INFO-02` | Fingerprint Web Server | Determine the version and type of a running web server to enable further discovery of any known vulnerabilities. |
| `WSTG-INFO-03` | Review Webserver Metafiles for Information Leakage | Identify hidden or obfuscated paths and functionality through the analysis of metadata files. - Extract and map other information that could lead to b… |
| `WSTG-INFO-04` | Enumerate Applications on Webserver | Enumerate the applications within scope that exist on a web server. |
| `WSTG-INFO-05` | Review Webpage Content for Information Leakage | Review webpage comments and metadata to find any information leakage. - Gather JavaScript files and review the JS code to better understand the applic… |
| `WSTG-INFO-06` | Identify application entry points | Identify possible entry and injection points through request and response analysis. |
| `WSTG-INFO-07` | Map execution paths through application | Map the target application and understand the principal workflows. |
| `WSTG-INFO-08` | Fingerprint Web Application Framework | Fingerprint the components being used by the web applications. |
| `WSTG-INFO-09` | Fingerprint Web Application |  |
| `WSTG-INFO-10` | Map Application Architecture | Generate a map of the application at hand based on the research conducted. |

### Configuration and Deploy Management Testing (CONF) {#wstg-conf}

| WSTG ID | Test | Objective |
|---|---|---|
| `WSTG-CONF-01` | Test Network Infrastructure Configuration | Review the applications' configurations set across the network and validate that they are not vulnerable. - Validate that used frameworks and systems … |
| `WSTG-CONF-02` | Test Application Platform Configuration | Ensure that defaults and known files have been removed. - Validate that no debugging code or extensions are left in the production environments. - Rev… |
| `WSTG-CONF-03` | Test File Extensions Handling for Sensitive Information | Dirbust sensitive file extensions, or extensions that might contain raw data (*e.g.* scripts, raw data, credentials, etc.). - Validate that no system … |
| `WSTG-CONF-04` | Review Old Backup and Unreferenced Files for Sensitive Information | Find and analyse unreferenced files that might contain sensitive information. |
| `WSTG-CONF-05` | Enumerate Infrastructure and Application Admin Interfaces | Identify hidden administrator interfaces and functionality. |
| `WSTG-CONF-06` | Test HTTP Methods | Enumerate supported HTTP methods. - Test for access control bypass. - Test XST vulnerabilities. - Test HTTP method overriding techniques. |
| `WSTG-CONF-07` | Test HTTP Strict Transport Security | Review the HSTS header and its validity. |
| `WSTG-CONF-08` | Test RIA cross domain policy | Review and validate the policy files. |
| `WSTG-CONF-09` | Test File Permission | Review and identify any rogue file permissions. |
| `WSTG-CONF-10` | Test for Subdomain Takeover | Enumerate all possible domains (previous and current). - Identify forgotten or misconfigured domains. |
| `WSTG-CONF-11` | Test Cloud Storage | Assess that the access control configuration for the storage services is properly in place. |

### Identity Management Testing (IDNT) {#wstg-idnt}

| WSTG ID | Test | Objective |
|---|---|---|
| `WSTG-IDNT-01` | Test Role Definitions | Identify and document roles used by the application. - Attempt to switch, change, or access another role. - Review the granularity of the roles and th… |
| `WSTG-IDNT-02` | Test User Registration Process | Verify that the identity requirements for user registration are aligned with business and security requirements. - Validate the registration process. |
| `WSTG-IDNT-03` | Test Account Provisioning Process | Verify which accounts may provision other accounts and of what type. |
| `WSTG-IDNT-04` | Testing for Account Enumeration and Guessable User Account | Review processes that pertain to user identification (*e.g.* registration, login, etc.). - Enumerate users where possible through response analysis. |
| `WSTG-IDNT-05` | Testing for Weak or unenforced username policy | Determine whether a consistent account name structure renders the application vulnerable to account enumeration. - Determine whether the application's… |

### Authentication Testing (ATHN) {#wstg-athn}

| WSTG ID | Test | Objective |
|---|---|---|
| `WSTG-ATHN-01` | Testing for Credentials Transported over an Encrypted Channel | Assess whether any use case of the web site or application causes the server or the client to exchange credentials without encryption. |
| `WSTG-ATHN-02` | Testing for Default Credentials | Enumerate the applications for default credentials and validate if they still exist. - Review and assess new user accounts and if they are created wit… |
| `WSTG-ATHN-03` | Testing for Weak Lock Out Mechanism | Evaluate the account lockout mechanism's ability to mitigate brute force password guessing.- Evaluate the unlock mechanism's resistance to unauthorize… |
| `WSTG-ATHN-04` | Testing for Bypassing Authentication Schema | Ensure that authentication is applied across all services that require it. |
| `WSTG-ATHN-05` | Testing for Vulnerable Remember Password | Validate that the generated session is managed securely and do not put the user's credentials in danger. |
| `WSTG-ATHN-06` | Testing for Browser Cache Weaknesses | Review if the application stores sensitive information on the client side. - Review if access can occur without authorization. |
| `WSTG-ATHN-07` | Testing for Weak Password Policy | Determine the resistance of the application against brute force password guessing using available password dictionaries by evaluating the length, comp… |
| `WSTG-ATHN-08` | Testing for Weak Security Question Answer | Determine the complexity and how straight-forward the questions are. - Assess possible user answers and brute force capabilities. |
| `WSTG-ATHN-09` | Testing for Weak Password Change or Reset Functionalities | Determine the resistance of the application to subversion of the account change process allowing someone to change the password of an account. - Deter… |
| `WSTG-ATHN-10` | Testing for Weaker Authentication in Alternative Channel | Identify alternative authentication channels. - Assess the security measures used and if any bypasses exists on the alternative channels. |

### Authorization Testing (ATHZ) {#wstg-athz}

| WSTG ID | Test | Objective |
|---|---|---|
| `WSTG-ATHZ-01` | Testing Directory Traversal File Include | Identify injection points that pertain to path traversal. - Assess bypassing techniques and identify the extent of path traversal. |
| `WSTG-ATHZ-02` | Testing for Bypassing Authorization Schema | Assess if horizontal or vertical access is possible. |
| `WSTG-ATHZ-03` | Testing for Privilege Escalation | Identify injection points related to privilege manipulation. - Fuzz or otherwise attempt to bypass security measures. |
| `WSTG-ATHZ-04` | Testing for Insecure Direct Object References | Identify points where object references may occur. - Assess the access control measures and if they're vulnerable to IDOR. |

### Session Management Testing (SESS) {#wstg-sess}

| WSTG ID | Test | Objective |
|---|---|---|
| `WSTG-SESS-01` | Testing for Session Management Schema | Gather session tokens, for the same user and for different users where possible. - Analyze and ensure that enough randomness exists to stop session fo… |
| `WSTG-SESS-02` | Testing for Cookies Attributes | Ensure that the proper security configuration is set for cookies. |
| `WSTG-SESS-03` | Testing for Session Fixation | Analyze the authentication mechanism and its flow. - Force cookies and assess the impact. |
| `WSTG-SESS-04` | Testing for Exposed Session Variables | Ensure that proper encryption is implemented. - Review the caching configuration. - Assess the channel and methods' security. |
| `WSTG-SESS-05` | Testing for Cross Site Request Forgery | Determine whether it is possible to initiate requests on a user's behalf that are not initiated by the user. |
| `WSTG-SESS-06` | Testing for Logout Functionality | Assess the logout UI. - Analyze the session timeout and if the session is properly killed after logout. |
| `WSTG-SESS-07` | Testing Session Timeout | Validate that a hard session timeout exists. |
| `WSTG-SESS-08` | Testing for Session Puzzling | Identify all session variables. - Break the logical flow of session generation. |
| `WSTG-SESS-09` | Testing for Session Hijacking | Identify vulnerable session cookies. - Hijack vulnerable cookies and assess the risk level. |

### Data Validation Testing (INPV) {#wstg-inpv}

| WSTG ID | Test | Objective |
|---|---|---|
| `WSTG-INPV-01` | Testing for Reflected Cross Site Scripting | Identify variables that are reflected in responses. - Assess the input they accept and the encoding that gets applied on return (if any). |
| `WSTG-INPV-02` | Testing for Stored Cross Site Scripting | Identify stored input that is reflected on the client-side. - Assess the input they accept and the encoding that gets applied on return (if any). |
| `WSTG-INPV-03` | Testing for HTTP Verb Tampering |  |
| `WSTG-INPV-04` | Testing for HTTP Parameter Pollution | Identify the backend and the parsing method used. - Assess injection points and try bypassing input filters using HPP. |
| `WSTG-INPV-05` | Testing for SQL Injection | Identify SQL injection points. - Assess the severity of the injection and the level of access that can be achieved through it. |
| `WSTG-INPV-06` | Testing for LDAP Injection | Identify LDAP injection points. - Assess the severity of the injection. |
| `WSTG-INPV-07` | Testing for XML Injection | Identify XML injection points. - Assess the types of exploits that can be attained and their severities. |
| `WSTG-INPV-08` | Testing for SSI Injection | Identify SSI injection points. - Assess the severity of the injection. |
| `WSTG-INPV-09` | Testing for XPath Injection | Identify XPATH injection points. |
| `WSTG-INPV-10` | Testing for IMAP SMTP Injection | Identify IMAP/SMTP injection points. - Understand the data flow and deployment structure of the system. - Assess the injection impacts. |
| `WSTG-INPV-11` | Testing for Code Injection | Identify injection points where you can inject code into the application. - Assess the injection severity. |
| `WSTG-INPV-12` | Testing for Command Injection | Identify and assess the command injection points. |
| `WSTG-INPV-13` | Testing for Format String Injection | Assess whether injecting format string conversion specifiers into user-controlled fields causes undesired behaviour from the application. |
| `WSTG-INPV-14` | Testing for Incubated Vulnerability | Identify injections that are stored and require a recall step to the stored injection. - Understand how a recall step could occur. - Set listeners or … |
| `WSTG-INPV-15` | Testing for HTTP Splitting Smuggling | Assess if the application is vulnerable to splitting, identifying what possible attacks are achievable. - Assess if the chain of communication is vuln… |
| `WSTG-INPV-16` | Testing for HTTP Incoming Requests | Monitor all incoming and outgoing HTTP requests to the Web Server to inspect any suspicious requests. - Monitor HTTP traffic without changes of end us… |
| `WSTG-INPV-17` | Testing for Host Header Injection | Assess if the Host header is being parsed dynamically in the application. - Bypass security controls that rely on the header. |
| `WSTG-INPV-18` | Testing for Server-side Template Injection | Detect template injection vulnerability points. - Identify the templating engine. - Build the exploit. |
| `WSTG-INPV-19` | Testing for Server-Side Request Forgery | Identify SSRF injection points. - Test if the injection points are exploitable. - Assess the severity of the vulnerability. |

### Error Handling (ERRH) {#wstg-errh}

| WSTG ID | Test | Objective |
|---|---|---|
| `WSTG-ERRH-01` | Testing for Improper Error Handling | Identify existing error output. - Analyze the different output returned. |
| `WSTG-ERRH-02` | Testing for Stack Traces |  |

### Cryptography (CRYP) {#wstg-cryp}

| WSTG ID | Test | Objective |
|---|---|---|
| `WSTG-CRYP-01` | Testing for Weak Transport Layer Security | Validate the service configuration. - Review the digital certificate's cryptographic strength and validity. - Ensure that the TLS security is not bypa… |
| `WSTG-CRYP-02` | Testing for Padding Oracle | Identify encrypted messages that rely on padding.- Attempt to break the padding of the encrypted messages and analyze the returned error messages for … |
| `WSTG-CRYP-03` | Testing for Sensitive Information Sent via Unencrypted Channels | Identify sensitive information transmitted through the various channels. - Assess the privacy and security of the channels used. |
| `WSTG-CRYP-04` | Testing for Weak Encryption | Provide a guideline for the identification weak encryption or hashing uses and implementations. |

### Business logic Testing (BUSL) {#wstg-busl}

| WSTG ID | Test | Objective |
|---|---|---|
| `WSTG-BUSL-01` | Test Business Logic Data Validation | Identify data injection points. - Validate that all checks are occurring on the back end and can't be bypassed. - Attempt to break the format of the e… |
| `WSTG-BUSL-02` | Test Ability to Forge Requests | Review the project documentation looking for guessable, predictable, or hidden functionality of fields. - Insert logically valid data in order to bypa… |
| `WSTG-BUSL-03` | Test Integrity Checks | Review the project documentation for components of the system that move, store, or handle data. - Determine what type of data is logically acceptable … |
| `WSTG-BUSL-04` | Test for Process Timing | Review the project documentation for system functionality that may be impacted by time. - Develop and execute misuse cases. |
| `WSTG-BUSL-05` | Test Number of Times a Function Can be Used Limits | Identify functions that must set limits to the times they can be called. - Assess if there is a logical limit set on the functions and if it is proper… |
| `WSTG-BUSL-06` | Testing for the Circumvention of Work Flows | Review the project documentation for methods to skip or go through steps in the application process in a different order from the intended business lo… |
| `WSTG-BUSL-07` | Test Defenses Against Application Mis-use | Generate notes from all tests conducted against the system. - Review which tests had a different functionality based on aggressive input. - Understand… |
| `WSTG-BUSL-08` | Test Upload of Unexpected File Types | Review the project documentation for file types that are rejected by the system. - Verify that the unwelcomed file types are rejected and handled safe… |
| `WSTG-BUSL-09` | Test Upload of Malicious Files | Identify the file upload functionality. - Review the project documentation to identify what file types are considered acceptable, and what types would… |

### Client Side Testing (CLNT) {#wstg-clnt}

| WSTG ID | Test | Objective |
|---|---|---|
| `WSTG-CLNT-01` | Testing for DOM-Based Cross Site Scripting | Identify DOM sinks. - Build payloads that pertain to every sink type. |
| `WSTG-CLNT-02` | Testing for JavaScript Execution | Identify sinks and possible JavaScript injection points. |
| `WSTG-CLNT-03` | Testing for HTML Injection | Identify HTML injection points and assess the severity of the injected content. |
| `WSTG-CLNT-04` | Testing for Client Side URL Redirect | Identify injection points that handle URLs or paths. - Assess the locations that the system could redirect to. |
| `WSTG-CLNT-05` | Testing for CSS Injection | Identify CSS injection points. - Assess the impact of the injection. |
| `WSTG-CLNT-06` | Testing for Client Side Resource Manipulation | Identify sinks with weak input validation. - Assess the impact of the resource manipulation. |
| `WSTG-CLNT-07` | Test Cross Origin Resource Sharing | Identify endpoints that implement CORS. - Ensure that the CORS configuration is secure or harmless. |
| `WSTG-CLNT-08` | Testing for Cross Site Flashing | Decompile and analyze the application's code. - Assess sinks inputs and unsafe method usages. |
| `WSTG-CLNT-09` | Testing for Clickjacking | Understand security measures in place. - Assess how strict the security measures are and if they are bypassable. |
| `WSTG-CLNT-10` | Testing WebSockets | Identify the usage of WebSockets. - Assess its implementation by using the same tests on normal HTTP channels. |
| `WSTG-CLNT-11` | Test Web Messaging | Assess the security of the message's origin. - Validate that it's using safe methods and validating its input. |
| `WSTG-CLNT-12` | Testing Browser Storage | Determine whether the website is storing sensitive data in client-side storage. - The code handling of the storage objects should be examined for poss… |
| `WSTG-CLNT-13` | Testing for Cross Site Script Inclusion | Locate sensitive data across the system. - Assess the leakage of sensitive data through various techniques. |

### API Testing (APIT) {#wstg-apit}

| WSTG ID | Test | Objective |
|---|---|---|
| `WSTG-APIT-01` | Testing GraphQL | Assess that a secure and production-ready configuration is deployed. - Validate all input fields against generic attacks. - Ensure that proper access … |
