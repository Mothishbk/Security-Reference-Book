<!-- status: done -->
## WEB-HUNT-37 · Security Misconfiguration {#web-hunt-37}

> **Source — OWASP-Hunting v1.0.2** · repo category `Security-Misconfiguration` · group *Config & design*. Imported verbatim: description, attack vectors, testing approach and **all payload files** (payloads unmodified). [OWASP-Hunting]

### In plain English [SRB]
Insecure defaults and leftovers — default creds, exposed admin/debug paths, verbose errors, missing hardening — handed to an attacker for free.

### Description
Security misconfiguration vulnerabilities arise from insecure default configurations, incomplete or ad-hoc configurations, open cloud storage, misconfigured HTTP headers, and verbose error messages containing sensitive information. These are among the most common security issues.

### Common Issues
- Default credentials
- Unnecessary features enabled
- Directory listing enabled
- Detailed error messages
- Outdated software
- Misconfigured security headers
- Open cloud storage buckets

### Common Attack Vectors
- Default admin interfaces
- Configuration files exposed
- Backup files accessible
- Development/debug modes enabled
- Unnecessary services running

### Testing Approach
Test for common misconfigurations, default credentials, exposed configuration files, and security header weaknesses.

### Payload files — imported verbatim [OWASP-Hunting]

<details class="payloads"><summary><code>default-credentials-payloads.txt</code> — 41 lines [OWASP-Hunting]</summary>

~~~~text
# Default Credentials Payloads

# Common username:password combinations
admin:admin
admin:password
administrator:administrator
root:root
root:toor
root:password
test:test
guest:guest
user:user
demo:demo

# Database default credentials
root:
admin:
sa:
postgres:postgres
mysql:mysql
oracle:oracle

# Application defaults
admin:admin123
admin:Admin123
administrator:password
webadmin:webadmin
sysadmin:sysadmin

# IoT/Network device defaults
admin:1234
admin:12345
admin:123456
root:12345
ubnt:ubnt
cisco:cisco

# Format variations
username: admin / password: (blank)
username: root / password: (blank)
username: administrator / password: administrator
~~~~

</details>

<details class="payloads"><summary><code>misconfiguration-paths-payloads.txt</code> — 78 lines [OWASP-Hunting]</summary>

~~~~text
# Common Misconfiguration Paths

# Admin panels
/admin
/admin/
/administrator
/admin/login
/admin/dashboard
/admincp
/wp-admin
/admin.php
/admin.html

# Configuration files
/.env
/config.php
/configuration.php
/config.yml
/config.json
/settings.py
/web.config
/application.properties
/.git/config
/.aws/credentials

# Backup files
/backup.sql
/database.sql
/dump.sql
/.backup
/old
/backup
/bak
/backup.zip
/site.tar.gz

# Debug/Info pages
/phpinfo.php
/info.php
/test.php
/debug
/trace
/console
/server-status
/server-info

# Directory listing
/.git/
/.svn/
/.hg/
/backup/
/temp/
/tmp/
/logs/
/log/

# Error pages that expose info
/error
/debug
/exception
/trace

# Cloud storage misconfigurations
/.aws/
/.azure/
/s3/
/.docker/
/kubernetes/

# API documentation
/api-docs
/swagger
/swagger.json
/swagger-ui
/api/v1/documentation
/docs
/graphql
/graphiql
~~~~

</details>

### Sources
OWASP-Hunting v1.0.2 — repo category `Security-Misconfiguration` (README + default-credentials-payloads.txt, misconfiguration-paths-payloads.txt), MIT-licensed.
