<!-- status: done -->
## WEB-HUNT-48 · Information Disclosure {#web-hunt-48}

> **Source — OWASP-Hunting v1.0.2** · repo category `Information-Disclosure` · group *Config & design*. Imported verbatim: description, attack vectors, testing approach and **all payload files** (payloads unmodified). [OWASP-Hunting]
>
> **SRB topic:** [WEB-SRV-08 · Information Disclosure](#web-srv-08)

### In plain English [SRB]
The app leaks internals — stack traces, version banners, `.git`/`.env`, secrets in JS — that make the next attack easy.

### Description
Information disclosure is the unintended exposure of source code, credentials, internal paths, configuration, version data, personal data or debugging output. By itself it is often low severity, but exposed secrets, source maps, VCS metadata and backups frequently lead directly to account or infrastructure compromise. This category collects the paths, headers and errors worth probing. For default paths and credentials also see `Security-Misconfiguration/`.

### Common Attack Vectors
- Exposed version-control metadata: `.git`, `.svn`, `.hg`
- Backup, temporary and editor files; archived source (`.zip`, `.tar.gz`, `.bak`, `~`, `.swp`)
- Environment and configuration files: `.env`, `config.php.bak`, `appsettings.json`, `web.config`
- JavaScript source maps and bundled secrets
- Debug endpoints, framework actuators, profilers and status pages
- API documentation, GraphQL introspection and schema files
- Verbose errors and stack traces; directory listing; user enumeration through messages and timing
- Response headers and HTML comments revealing versions and internal hosts
- Cloud storage and CI artifacts left public

### Testing Approach
Probe from a small, polite wordlist and read the status, size and content type of every hit. A real finding contains sensitive data, not just a 200 for a path that returns the home page (soft-404). Verify by checking that the content is what the path suggests: a `.git/HEAD` containing `ref:`, a `.env` with `KEY=value` lines. Report credentials as exposed without using them. Rate-limit your requests and stay within scope.

### References
- [OWASP WSTG: Information Gathering](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP A05:2021 Security Misconfiguration](https://owasp.org/Top10/A05_2021-Security_Misconfiguration/)
- [CWE-200: Exposure of Sensitive Information](https://cwe.mitre.org/data/definitions/200.html)

### Payload files — imported verbatim [OWASP-Hunting]

<details class="payloads"><summary><code>information-disclosure-payloads.txt</code> — 290 lines [OWASP-Hunting]</summary>

~~~~text
# Information Disclosure Payloads
# Paths relative to the web root. Confirm the content type and body, not just the status code.

# Version control metadata
/.git/HEAD
/.git/index
/.git/logs/HEAD
/.git/refs/heads/main
/.git/refs/heads/master
/.git/packed-refs
/.git/description
/.git/COMMIT_EDITMSG
/.git/info/exclude
/.gitignore
/.gitmodules
/.svn/entries
/.svn/wc.db
/.hg/hgrc
/.hg/store/00manifest.i
/.bzr/branch-format
/CVS/Entries
/.DS_Store

# Environment, configuration and secret files
/.env.local
/.env.production
/.env.development
/.env.staging
/.env.backup
/.env.bak
/.env.example
/.env.save
/env.js
/config.js
/config.yaml
/config.php.bak
/config.inc.php
/configuration.php~
/local_settings.py
/application.yml
/appsettings.json
/appsettings.Development.json
/Web.config
/web.config.bak
/wp-config.php
/wp-config.php.bak
/wp-config.php.old
/wp-config.php~
/wp-config.txt
/secrets.json
/credentials.json
/serverless.yml
/docker-compose.yml
/docker-compose.override.yml
/Dockerfile
/.dockerenv
/.npmrc
/.yarnrc
/.pypirc
/.netrc
/.ssh/id_rsa
/.ssh/authorized_keys
/.htpasswd
/.htaccess
/id_rsa
/id_rsa.pub
/database.yml
/config/database.yml
/config/secrets.yml
/config/master.key
/parameters.yml
/app/config/parameters.yml
/terraform.tfstate
/terraform.tfstate.backup
/.terraform/terraform.tfstate

# Backup and temporary files
/backup.tar.gz
/backup.sql.gz
/backup.tgz
/backup.bak
/backups/
/db.sql
/data.sql
/site.zip
/www.zip
/web.zip
/website.zip
/public_html.zip
/html.zip
/src.zip
/source.zip
/app.zip
/release.zip
/old/
/old.zip
/archive.zip
/index.php.bak
/index.php~
/index.php.old
/index.php.orig
/index.php.save
/index.php.swp
/index.php.txt
/index.html.bak
/index.bak
/.index.php.swp
/#index.php#
/index.php.1
/main.js.bak
/app.js.bak
/server.js.bak
/admin.php.bak

# JavaScript source maps and bundles
/main.js.map
/app.js.map
/bundle.js.map
/static/js/main.js.map
/static/js/bundle.js.map
/assets/index.js.map
/_next/static/chunks/main.js.map
/webpack.config.js
/package.json
/package-lock.json
/yarn.lock
/composer.json
/composer.lock
/Gemfile
/Gemfile.lock
/requirements.txt
/Pipfile.lock
/go.mod
/pom.xml
/build.gradle
/.babelrc
/tsconfig.json
/sourceMappingURL

# Debug, status and profiling endpoints
/debug/
/debug/vars
/debug/pprof/
/debug/default/view
/_debug
/__debug__/
/_profiler/
/_profiler/latest
/_ignition/health-check
/_ignition/execute-solution
/status
/stats
/health
/healthz
/readyz
/metrics
/prometheus
/info
/php.php
/i.php
/test.html
/elmah.axd
/trace.axd
/Trace.axd
/glimpse.axd
/error_log
/errors.log
/debug.log
/php_errors.log
/access.log
/storage/logs/laravel.log
/var/log/
/application.log
/app.log
/npm-debug.log

# Framework actuators and consoles
/actuator/env
/actuator/health
/actuator/heapdump
/actuator/threaddump
/actuator/mappings
/actuator/configprops
/actuator/beans
/actuator/loggers
/actuator/httptrace
/actuator/metrics
/actuator/prometheus
/actuator/jolokia
/env
/heapdump
/mappings
/h2-console
/rails/info/properties
/rails/info/routes
/manager/html
/web-console/
/solr/
/jolokia/

# API documentation and schema files
/swagger.yaml
/swagger/v1/swagger.json
/v2/api-docs
/v3/api-docs
/openapi.json
/openapi.yaml
/api/docs
/redoc
/playground
/altair
/api/graphql
/.well-known/openid-configuration
/.well-known/security.txt
/.well-known/assetlinks.json
/.well-known/apple-app-site-association
/wsdl
/?wsdl
/service.asmx?wsdl
/crossdomain.xml
/clientaccesspolicy.xml
/sitemap.xml
/robots.txt
/humans.txt

# Directory listing indicators (look for these strings in a response body)
Index of /
Directory listing for /
Parent Directory
[To Parent Directory]
<title>Index of

# Verbose error and stack-trace probes (inputs that commonly trigger a framework error page)
/%
/%00
/..;/
/?id='
/?id[]=1
/?page=-1
/?q=%ff
/index.php?param[]=
/<script>
{"id":
{"a":1,}
Content-Type: application/json with an invalid body
Content-Type: application/xml with an invalid body
Accept: application/x-unknown
Accept-Language: ../
Cookie: PHPSESSID[]=1

# Response header and body leakage to review
Server:
X-Powered-By:
X-AspNet-Version:
X-AspNetMvc-Version:
X-Generator:
X-Runtime:
X-Backend-Server:
Via:
X-Debug-Token-Link:
X-Debug-Token:
<!-- TODO
<!-- password
<!-- admin
<!-- BEGIN
<!-- internal
<meta name="generator"

# Cloud and CI exposure (see Cloud-Container-Security and Supply-Chain-CI-CD)
/.github/
/.gitlab-ci.yml
/.circleci/config.yml
/Jenkinsfile
/azure-pipelines.yml
/.travis.yml
/appveyor.yml
/bitbucket-pipelines.yml
/buildspec.yml
/cloudbuild.yaml
/.idea/workspace.xml
/.vscode/settings.json
/.vscode/launch.json

# User and account enumeration signals (compare message, status code, length and time)
Invalid username
Invalid password
User does not exist
No account found with that email
An email has been sent if the account exists
Account locked
~~~~

</details>

### Sources
OWASP-Hunting v1.0.2 — repo category `Information-Disclosure` (README + information-disclosure-payloads.txt), MIT-licensed. Cross-ref: WEB-SRV-08 · Information Disclosure.
