# Active Directory sign-in for Nginx Proxy Manager

This fork adds an optional Active Directory login to the NPM administration UI, independent of proxy-host Access Lists. LDAP is disabled by default; local accounts continue to work if LDAP is disabled or the domain controller is unreachable.

## Build and deployment

The production and development Dockerfiles install Debian's OpenLDAP `ldap-utils` package. No new Node dependencies are required. The database migration creates two new tables on startup; existing NPM data is retained. Back up the database, `/data` and certificates before upgrading, and first test the image against a separate copy of the database.

From the repository root, on a machine with Docker:

```bash
./scripts/ci/frontend-build
docker build --build-arg TARGETPLATFORM=linux/amd64 \
  --build-arg BUILD_VERSION=2.17.1-ldap \
  -f docker/Dockerfile -t nginx-proxy-manager:2.17.1-ldap .
```

Set your Compose service image to `nginx-proxy-manager:2.17.1-ldap`. Keep your existing volumes, database settings, ports and network. Do not use the unmodified upstream image for the LDAP feature. For ARM64 set TARGETPLATFORM accordingly. The Docker image has not yet been built against a live AD deployment.

## Keeping the fork current

The image stamps the upstream release number from `.version` with a `-ldap` suffix at build time without changing the source package version. NPM's upstream update check remains enabled. When a new upstream release is available, merge that release into the LDAP branch, resolve any conflicts, run the tests and rebuild the fork image. Do not replace the fork image with the upstream image or the LDAP login will be unavailable.

## Setup

Sign in with an existing local administrator and open **Settings → LDAP / Active Directory**. Enter:

| Setting | Example |
| --- | --- |
| LDAP server URL | `ldaps://dc.example.local:636` |
| AD DNS domain | `example.local` |
| NetBIOS domain (optional) | `EXAMPLE` |
| User search base DN | `DC=example,DC=local` |
| Required administrator group DN | `CN=NPMAdmins,OU=Groups,DC=example,DC=local` |
| Trusted directory CA | PEM-encoded root/intermediate CA certificates if needed |

Use the DNS name present in the domain controller's TLS certificate. LDAPS is recommended; `ldap://` always uses mandatory StartTLS. Certificate chain and server name verification cannot be disabled. With no custom CA, the image's system CA bundle is used. Use HTTPS for the NPM administrative UI as well.

The group DN must be the actual distinguished name, not merely its short name. A domain administrator can find it using PowerShell:

```powershell
Get-ADGroup -Identity NPMAdmins | Select-Object Name, DistinguishedName
```

Enter a test **group member** username and password and click **Test connection**. It verifies the credential, TLS, search and group membership without changing settings or provisioning users. This version binds as the logging-in user, so no permanent service-account password is required. The user must have read access to their own directory attributes and group membership (normally allowed in AD).

Enable LDAP and save. On the login screen, **Active Directory (LDAP)** is selected by default when LDAP is enabled; **Local account** remains available in the sign-in method menu. If LDAP is disabled or its status cannot be loaded within five seconds, the page defaults to local sign-in. Sign in with Active Directory using a sAMAccountName (`alice`), its domain-qualified form (`EXAMPLE\\alice`), or `alice@example.local` with the configured DNS suffix. Arbitrary alternate UPN suffixes and OpenLDAP schemas are not supported. Nested AD group membership is supported via LDAP_MATCHING_RULE_IN_CHAIN, except primary-group-only membership.

## Authorization and security

- Only an authenticated member of the required AD group can sign in. All such accounts receive the NPM administrator role on first login and the role is restored at later domain logins. Use an appropriately restricted AD administration group.
- LDAP identities are mapped by domain and AD objectGUID, not email; an existing local NPM user is never linked automatically. If the generated email collides with an existing user, LDAP login fails rather than sharing the account. Resolve the email conflict manually.
- Domain passwords are never saved in NPM's database or put in process arguments. OpenLDAP receives the password using a mode-0600 temporary file in Linux shared memory, removed after each request. The container needs writable `/dev/shm` (available in standard Docker).
- LDAP accounts have no usable local password and cannot be impersonated using NPM's "Login as" feature. NPM's existing optional 2FA flow remains available.
- LDAP sessions expire after at most one hour, are not extended by token refresh, and are revoked when LDAP settings change. Group membership is checked on every new domain login, not every request. To immediately revoke a user's current session, disable the user in NPM; to revoke all LDAP sessions, disable LDAP or change its settings. Keep a working local emergency administrator account.
- This authenticates the NPM admin UI only. It does not configure LDAP-based protection of proxied websites.

## Verification before production

Run the new isolated client tests with `node --test backend/test/ldap-client.test.js`. They mock the directory search layer; run the existing frontend and backend suites as well. On a staging installation connected to your AD, verify successful login for both direct and nested group members, failure for non-members and bad passwords, TLS rejection for an untrusted CA, unchanged local login, optional 2FA, disabled-user behavior, and session expiry after one hour. Verify SQLite/MariaDB/PostgreSQL migration against the engine you use before replacing your live image.
