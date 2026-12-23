# Deploying bgk-vuln-radar

This guide installs the radar on **dcvmcp01** (10.150.118.228), next to the r7ivm (port
4446) and openwebUI (4447) stacks: an nginx container that terminates TLS and serves the
UI, the API, two background workers, a PostgreSQL database and a one-shot migration job.
Users reach it through the Citrix NetScaler at <https://vr.cdc.bgk-it.de>, or directly at
<https://dcvmcp01.bgk-it.de:4444>. Host name, address and port are variables in `.env`,
so another host works the same way.

State of the software: phase 0 of [docs/PLAN.md](docs/PLAN.md) and the first parts of phase 1.
Sign-in with local accounts (OIDC can be added later), sites, teams and roles, audit log, the
daily Rapid7 import that fills each site's software (step 11), the vulnerability data from
CVE List V5, NVD, CISA KEV and FIRST EPSS with a lookup page (step 12), the Linux
distributions' advisories with the matching and its findings (step 13), what Rapid7 knows
of each finding (step 14), identity resolution (step 15), the digest and P1 mails each
user switches on for themselves (step 16), triage (step 17), the radar (step 18), and ENISA's
EUVD and the Nuclei templates (step 19).

Plan about an hour. For how it works and why, see [README.md](README.md).

## Prerequisites

- dcvmcp01: Ubuntu 24.04.4 LTS (x86_64) with Docker Engine 28 or later and the Compose
  plugin, as for the openwebUI and r7ivm stacks (`docker version`, `docker compose
  version`). See [Ubuntu host](#ubuntu-host).
- Memory and disk: the containers are limited to about 9.5 GB RAM together (database
  4 GB); the full radar (phase 1) needs about 50 GB for Docker volumes. On dcvmcp01 they
  share the host with Ollama and the r7ivm stack.
- A TLS certificate for the host name (`dcvmcp01.bgk-it.de`, plus `dcvmcp01` and the IP if
  users type those). The one of the openwebUI and r7ivm stacks in `/opt/openwebui/certs`
  is reused (step 4).
- A NetScaler virtual server for `vr.cdc.bgk-it.de` on port 443, with its own certificate
  for that name, see [Appendix: NetScaler configuration](#appendix-netscaler-configuration).
- The network access in [Firewall requirements](#firewall-requirements): port 4444 from
  the NetScaler; at runtime HTTPS to the feed hosts, directly (there is no corporate proxy);
  while building, Docker Hub, `ghcr.io`, PyPI and npm.
- For backups: a GnuPG public key of the backup recipient, and a directory on a disk that
  is itself backed up.

## Firewall requirements

Everything the radar needs from the network, for firewall change requests. dcvmcp01
(10.150.118.228) connects directly, without a proxy; the containers' connections leave with
the host's address. On the host itself, `scripts/egress-firewall.sh` lets the containers
open only DNS and HTTPS to public addresses (step 7), and each feed may contact only its own
hosts, redirects included. A perimeter firewall that filters by destination needs the hosts
below.

**Inbound**

| From | To | Port | Purpose |
|---|---|---|---|
| Users | NetScaler VIP of `vr.cdc.bgk-it.de` | TCP 443 | The radar's address |
| NetScaler SNIP 10.254.1.30 | dcvmcp01, 10.150.118.228 | TCP 4444 | Backend connection and health monitor ([appendix](#appendix-netscaler-configuration)) |

**Outbound to the internet:** HTTPS (TCP 443) from dcvmcp01, 10.150.118.228. *Needed*:
*now* for what the installed version uses; *phase 1* for the feeds that follow next (request
them now, so they do not wait for the firewall); *later* for phases 2 and 3 of
[docs/PLAN.md](docs/PLAN.md).

| Destination | Purpose | Needed |
|---|---|---|
| `api.github.com`, `github.com`, `release-assets.githubusercontent.com`, `objects.githubusercontent.com` | CVE List V5 (step 12) | now |
| `www.cisa.gov` | CISA KEV (step 12) | now |
| `epss.empiricalsecurity.com` | FIRST EPSS (step 12) | now |
| `eu.api.insight.rapid7.com`, `s3.eu-central-1.amazonaws.com` | Rapid7 import (step 11) and vulnerability content (step 14): the API, and the export files it links to on Amazon S3 | now |
| `security-metadata.canonical.com` | Ubuntu advisories (step 13) | now |
| `linux.oracle.com` | Oracle Linux advisories (step 13) | now |
| `security.almalinux.org` | AlmaLinux advisories (step 13) | now |
| `services.nvd.nist.gov` | NVD: CVSS scores and affected products (step 12) | now |
| `euvdservices.enisa.europa.eu` | ENISA EU Vulnerability Database (step 19) | now |
| `securewithumer.github.io` | Exploit-Index: not used (decided 2026-10-27); the rule can go | – |
| `raw.githubusercontent.com` | Metasploit module data (Rapid7 coverage) and Nuclei templates (step 19) | now |
| `www.rapid7.com` | Rapid7's blog posts on emergent threats (Rapid7 coverage) | phase 1 |
| `www.debian.org`, `deb.debian.org` | Debian advisories and package index | phase 1, once Debian machines join a site |
| the host in the Teams webhook URL (`*.logic.azure.com` or `*.powerplatform.com`, as the URL says) | P1 cards and the daily digest in Teams (step 28) | now |
| `login.microsoftonline.com` | Sign-in with Entra ID ([step 9](#9-single-sign-on-later-optional)) | if Entra ID is used |
| `osv-vulnerabilities.storage.googleapis.com`, `api.osv.dev` | OSV: open-source packages | later |
| `wid.cert-bund.de` | BSI CERT-Bund advisories (step 24) | now |
| `gitlab.com` | Exploit-DB's list of exploits (`files_exploits.csv`, step 27) | now |
| `api.msrc.microsoft.com` | Microsoft's Security Update Guide (step 25) | requested 2026-10-27 |
| `www.heise.de`, `rss.golem.de`, `www.bsi.bund.de`, `www.bleepingcomputer.com`, `thehackernews.com`, `feeds.feedburner.com`, `www.theregister.com`, `isc.sans.edu` | The IT security press and BSI's notices for the News page (step 30); `wid.cert-bund.de` and `www.cisa.gov` are open already. `www.golem.de` was requested with them and is not contacted any more (golem.de's articles are not read): that rule can go | now (in place since 2026-11-26) |
| `api.theregister.com` | The Register's feed: its address on `www.theregister.com` redirects there (step 30); until the rule is in place the feed is reported as a problem of the `news` run | to request (found 2026-11-26) |
| `nvd.nist.gov` | NVD's yearly files | later |
| `api.msrc.microsoft.com` | Microsoft's fixed builds per CVE | later |
| the hosts of CSAF providers that get enabled (Red Hat, Siemens, ...) | Vendors' advisories | later |

**Outbound to internal hosts.** On dcvmcp01 these are opened in `.env` as well (step 7): the
DNS servers with `EGRESS_DNS`, the others with `EGRESS_ALLOW`. Public addresses on TCP 443
are open there already.

| Destination | Port | Purpose | Needed |
|---|---|---|---|
| DNS 10.150.127.133 and 10.150.127.134 | UDP and TCP 53 | Name resolution | now |
| The SMTP relay | TCP 25 (or 465, 587), as the relay expects | The digest and the P1 mails (step 16) | once the relay is set up |
| An on-premises IdP (AD FS, Keycloak) | TCP 443 | Sign-in (step 9) | if one is used |

**While building.** An update builds the images on dcvmcp01 (`install-update.sh`, or
`docker compose build`), HTTPS to:

| Destination | Purpose |
|---|---|
| `registry-1.docker.io`, `auth.docker.io`, `production.cloudflare.docker.com` | Docker Hub: the base images (Python, Node, nginx, PostgreSQL) |
| `ghcr.io`, `pkg-containers.githubusercontent.com` | GitHub's container registry: the uv image |
| `pypi.org`, `files.pythonhosted.org` | Python packages |
| `registry.npmjs.org` | pnpm and the UI's packages |
| `dl-cdn.alpinelinux.org` | Alpine's package index: the security updates of the proxy's and the database's image. Without it the build stops (`apk upgrade`: "Not continuing due to stale/unavailable repositories") |
| `deb.debian.org`, HTTP (port 80) | Debian's package index: the security updates of the backend image. Without it the build goes on **without them**: `apt-get update` only warns |

Notes for the network administrators:

- **By name, not by address.** Most of these names point to content delivery networks
  (GitHub, Fastly, Akamai, CloudFront, Cloudflare) whose addresses change; rules need FQDN
  objects or filtering by TLS server name.
- **No TLS inspection.** The radar trusts only the public certificate authorities; no
  corporate CA is installed in its images. A firewall that breaks TLS open for inspection
  makes the feeds fail.
- **A missing rule** shows on the radar's **Sources** page as `failing`, with a connection
  error; nothing else stops working.

## Ubuntu host

dcvmcp01 runs Ubuntu 24.04.4 LTS with Docker, which the openwebUI and r7ivm stacks already
use; nothing needs to be installed. Two things differ from those stacks:

- **ufw does not protect the radar's port.** Their nginx runs in the host network, so the
  ufw rules for 4446 and 4447 apply to it. The radar's TLS proxy publishes port 4444
  through Docker instead, and Docker's rules for published ports bypass ufw: a ufw rule for
  4444 has no effect. Who may connect is set with `INGRESS_ALLOW` in `.env`, and
  `scripts/egress-firewall.sh` enforces it in Docker's `DOCKER-USER` chain (step 7).
- **No SELinux.** The `:z` labels on the bind mounts in docker-compose.yml are for SELinux
  hosts; Docker ignores them on Ubuntu. Docker's default AppArmor profile stays active.

## 1. Copy the files to the host

Without git on the host, build a release archive on a machine with the repository and copy
it over through the jump host. Before building, `make check` (lint, types, tests, the UI's
build) and `make audit`: the locked dependencies against the advisory databases (pip-audit for
the backend, `pnpm audit` for the UI). A known vulnerability in what the images ship stops the
audit; update the dependency (`uv lock --upgrade-package <name>`, `pnpm update <name> --depth
10`), moving the supply-chain cooldown dates forward where they block the fix (`exclude-newer`
in `backend/pyproject.toml`, at least a week in the past; `minimumReleaseAge` in
`frontend/pnpm-workspace.yaml`). First run 2026-10-29: certifi (the CA bundle the feeds trust)
and, in the UI, seroval and undici; all three updated. `make-release.sh` prints these commands
with the real file name:

```sh
# on the dev machine
make check audit
bash scripts/make-release.sh ~/releases
scp -J <you>@<jumphost> ~/releases/bgk-vuln-radar-<version>-<date>.tar.gz \
    ~/releases/bgk-vuln-radar-<version>-<date>.tar.gz.sha256 <you>@dcvmcp01.bgk-it.de:/tmp/
# on dcvmcp01
cd /tmp && sha256sum -c bgk-vuln-radar-<version>-<date>.tar.gz.sha256
sudo mkdir /opt/radar && sudo tar -C /opt/radar -xzf /tmp/bgk-vuln-radar-<version>-<date>.tar.gz
cd /opt/radar
```

With access to the git server, clone instead (the path is an example):

```sh
sudo git clone git@git.test.bg-kliniken.de:location/bgkit/cyber-security/bgk_vuln_radar.git /opt/radar
cd /opt/radar
```

All commands below run in `/opt/radar` as root (or with `sudo`).

## 2. Configure `.env`

```sh
cp .env.example .env
chmod 600 .env
```

The example is filled in for dcvmcp01. Check:

- `RADAR_HOSTNAME`, `TLS_BIND_ADDRESS`, `TLS_PUBLIC_PORT`: the host's own address
  (`https://dcvmcp01.bgk-it.de:4444`).
- `RADAR_PUBLIC_URL`: the NetScaler address users open, `https://vr.cdc.bgk-it.de`. Setup
  links and sign-in point there. Port 4444 accepts only the NetScaler (step 7), so set up
  the NetScaler virtual server first.
- `TLS_TRUSTED_PROXY`: the NetScaler's SNIP, `10.254.1.30`, so the audit log shows client
  addresses instead of the SNIP (appendix).
- `INGRESS_ALLOW`: who may connect to port 4444: only the SNIP, `10.254.1.30`; dcvmcp01
  itself always can (step 7).
- `EGRESS_DNS`: `"10.150.127.133 10.150.127.134"`. Docker forwards the containers' DNS
  queries to the host's resolvers, so these must be the servers in the host's
  `/etc/resolv.conf` (step 7).
- `RADAR_NET_*`: the Docker subnets. They must not overlap networks of the other stacks:

  ```sh
  docker network inspect $(docker network ls -q) --format '{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}'
  ```

## 3. Create the secrets

Docker mounts each file in `secrets/` into the containers that need it. Nothing secret
goes into `.env` or the environment: the application refuses to start if it finds a
password there.

```sh
mkdir -m 700 secrets
openssl rand -base64 36 | tr -d '\n/+=' > secrets/db_owner_password
openssl rand -base64 36 | tr -d '\n/+=' > secrets/db_app_password
openssl rand -base64 48 | tr -d '\n' > secrets/app_secret_key
: > secrets/oidc_client_secret          # empty: no identity provider (step 9)
: > secrets/rapid7_api_key              # empty until step 11 (Rapid7 import)
: > secrets/github_token                # empty, or a token (step 12)
: > secrets/nvd_api_key                 # empty, or the NVD key (step 12)
: > secrets/smtp_password               # empty, or the mail relay's password (step 16)
: > secrets/smtp_ca                     # empty, or an internal CA's bundle (step 16)
: > secrets/teams_webhook               # empty, or the Teams channel's webhook URL (step 28)

# Read by one container user (10010, the application):
chown 10010:10010 secrets/app_secret_key secrets/oidc_client_secret secrets/rapid7_api_key \
    secrets/github_token secrets/nvd_api_key secrets/smtp_password secrets/smtp_ca secrets/teams_webhook
chmod 400 secrets/app_secret_key secrets/oidc_client_secret secrets/rapid7_api_key \
    secrets/github_token secrets/nvd_api_key secrets/smtp_password secrets/smtp_ca secrets/teams_webhook
# Read by two container users (postgres 70 and the application 10010). The
# 0700 directory keeps them private on the host.
chmod 444 secrets/db_owner_password secrets/db_app_password
ls -ln secrets
# -r--r--r-- 1     0     0 48 ... db_app_password
# -r--r--r-- 1     0     0 48 ... db_owner_password
# -r-------- 1 10010 10010 64 ... app_secret_key
# -r-------- 1 10010 10010  0 ... github_token
# -r-------- 1 10010 10010  0 ... nvd_api_key
# -r-------- 1 10010 10010  0 ... oidc_client_secret
# -r-------- 1 10010 10010  0 ... rapid7_api_key
# -r-------- 1 10010 10010  0 ... smtp_ca
# -r-------- 1 10010 10010  0 ... smtp_password
```

`app_secret_key` encrypts the TOTP seeds of local accounts. If it is lost or changed, every
local account needs a new setup link (see [Recovery](#recovery)). Keep a copy in the
password safe.

## 4. Install the TLS certificate

The radar uses the same certificate as the openwebUI and r7ivm stacks on dcvmcp01, in the
same layout: `certs/fullchain.pem` (leaf first) and `certs/privkey.pem`, owned by the
nginx user (UID 101). `-a` keeps owner and modes:

```sh
cp -a /opt/openwebui/certs .
ls -ln certs
# dr-x------ ... 101 101 ... .
# -r-------- ... 101 101 ... fullchain.pem
# -r-------- ... 101 101 ... privkey.pem
```

Without that folder, convert the `.pfx` as in the r7ivm guide (`r7IVMopenwebUI/DEPLOYMENT.md`,
step 6). Either way, check that key and certificate belong together (the two hashes are
identical) and that the names cover the host addresses users type:

```sh
openssl x509 -in certs/fullchain.pem -noout -subject -enddate -ext subjectAltName
openssl x509 -in certs/fullchain.pem -noout -pubkey | sha256sum
openssl pkey -in certs/privkey.pem -pubout | sha256sum
```

The certificate is renewed together with the other stacks: copy the folder again and run
`docker compose restart proxy`. Users who come through the NetScaler see the NetScaler's
own certificate (appendix).

## 5. Build and start

```sh
docker compose build
docker compose up -d --wait
docker compose ps -a
# radar-db, radar-api, radar-proxy: Up (healthy); radar-worker, radar-worker-egress: Up
# radar-migrate: Exited (0)  - it ran the migrations and the grants, as intended
docker compose logs migrate | tail -1
# schema up to date; privileges granted to radar_app
```

## 6. Check from the outside

```sh
curl -sI https://dcvmcp01.bgk-it.de:4444/login | grep -iE '^(HTTP|content-security)'
# HTTP/2 200
# content-security-policy: default-src 'none'; script-src 'self'; ...
curl -s -o /dev/null -w '%{http_code}\n' https://dcvmcp01.bgk-it.de:4444/api/session
# 401                                   (not signed in)
curl -s -o /dev/null -w '%{http_code}\n' https://dcvmcp01.bgk-it.de:4444/api/health/ready
# 404                                   (health checks are internal only)
```

Once the NetScaler virtual server exists, the same through it:

```sh
curl -s -o /dev/null -w '%{http_code}\n' https://vr.cdc.bgk-it.de/api/session
# 401
```

## 7. Restrict network traffic

Only the NetScaler needs to reach port 4444 (and dcvmcp01 itself, which always can). Only `worker-egress` (feeds, mail) and `api` (a future IdP) need to
leave the host; the TLS proxy container needs nothing. There is no corporate proxy, so they
connect directly. ufw cannot enforce this for Docker (see [Ubuntu host](#ubuntu-host)), so
`scripts/egress-firewall.sh` puts the rules into Docker's `DOCKER-USER` chain:

- port 4444 accepts new connections only from `INGRESS_ALLOW`, the NetScaler's SNIP
  10.254.1.30. Connections from dcvmcp01 itself always work, e.g. checks with `curl` on the
  host. A monitoring system checks `https://vr.cdc.bgk-it.de` instead.
- the `egress` network may ask the DNS servers in `EGRESS_DNS` and open HTTPS (tcp/443)
  to public addresses. All private ranges (10/8, 172.16/12, 192.168/16, ...) stay closed,
  so a compromised feed parser cannot reach the internal network. Which hosts the radar
  actually fetches from is limited again by the application's own allowlist.
- internal hosts the radar needs (the SMTP relay, step 16; an on-prem IdP) are opened one by
  one with `EGRESS_ALLOW`.
- the `public` network may not open any connection.

In `.env`:

```sh
INGRESS_ALLOW="10.254.1.30"              # the NetScaler's SNIP only
EGRESS_DNS="10.150.127.133 10.150.127.134"
# EGRESS_ALLOW="10.150.1.25:25"          # internal ip:port, e.g. the SMTP relay (step 16)
```

The rules cover traffic to and from containers. Services of the host itself (sshd,
anything listening on 10.150.118.228 outside Docker) stay with ufw. To change a value
later: `systemctl stop radar-egress-firewall`, edit `.env`, `systemctl start
radar-egress-firewall` (stopping removes the rules of the current values).

Install the script as a service, so the rules come back whenever Docker restarts:

```sh
bash scripts/egress-firewall.sh show   # what will be added
cp systemd/radar-egress-firewall.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now radar-egress-firewall.service
```

If the perimeter firewall restricts outbound traffic by destination, it needs the hosts in
[Firewall requirements](#firewall-requirements). Check, from a machine outside
`INGRESS_ALLOW` and from the host:

```sh
curl -sk -m 5 -o /dev/null -w '%{http_code}\n' https://dcvmcp01.bgk-it.de:4444/api/session
# 000                                    (from outside INGRESS_ALLOW: dropped, by design)
# 401                                    (on dcvmcp01 itself; users go through the NetScaler)
docker compose run --rm --no-deps worker-egress ingest cisa_kev
# {"source": "cisa_kev", "status": "success", ..., "records_seen": 17xx}
docker compose exec worker-egress python -c "import socket; socket.create_connection(('vr.cdc.bgk-it.de', 443), 5)"
# TimeoutError: timed out                (the internal VIP is closed, by design)
docker compose exec worker python -c "import urllib.request as u; u.urlopen('https://www.cisa.gov', timeout=5)"
# urllib.error.URLError: ... Temporary failure in name resolution   (no route out, by design)
```

## 8. The first admin

Local accounts sign in with user name, password and a code from an authenticator app. The
first admin is created on the command line; it prints a one-time setup link instead of
asking for a password:

```sh
docker compose run --rm --no-deps api create-admin --username radar-admin --display-name "Radar Admin"
# Setup link for 'radar-admin', valid until 2026-10-25 12:24 (UTC). It is shown only once.
#   https://vr.cdc.bgk-it.de/setup#3jQ...
```

Open the link: it shows a QR code for the authenticator app (Microsoft Authenticator, Google
Authenticator, FreeOTP, ...), asks for a password (at least 12 characters) and a first
code. Then sign in.

Everyone else: **Users → New account** (as admin). The radar shows the new account's setup
link once; give it to the person over a trusted channel. Five failed sign-ins lock an
account for 15 minutes; every attempt is in the audit log.

Then create the sites under **Sites → New site**, one per location or independent unit (for
example `bgk` for central hosting, `bga` for BGA in Bremen), and add their people under
**Sites → Members** as viewer, analyst or owner. A site is a location or organisational unit,
such as central hosting or BGA. Each has its own software and findings, visible only to its
members and to admins; members of a site's teams see their team's part only. Sites are kept
apart: members see their own sites only. Admins see every site and every team, so keep the
admin group small.
A site that is no longer needed, a test site say, is deleted by an admin under **Sites →
Delete** after typing its short name, with its software, findings, teams and members; the
audit log keeps its entries.

Inside a site, its owners (and admins) create teams under **Sites → Teams**, for example
`linux` or `network`, and add people as viewer or analyst. Members of a team see the site
and their own teams, nothing of other teams and nothing site-wide; from phase 1 they see
the software their team owns and its CVEs. A site role covers the whole site.

## 9. Single sign-on later (optional)

Without an identity provider nothing needs to be done here. Once one is available (Entra ID,
AD FS 2016+ or Keycloak), register an application at the IdP:

- **Redirect URI:** `https://vr.cdc.bgk-it.de/api/auth/oidc/callback` (the
  `RADAR_PUBLIC_URL`)
- **Flow:** authorization code (the radar adds PKCE and nonce), confidential client with
  a client secret
- **Claims:** a claim with the user's groups or app roles. Entra ID: emit `groups`
  (security groups assigned to the app) or define app roles (claim `roles`). Restrict sign-in
  to assigned users ("Assignment required").

Then the client secret into its file, the rest into `.env`, and restart the api:

```sh
printf '%s' 'the-client-secret' > secrets/oidc_client_secret
```

```sh
RADAR_OIDC_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0
RADAR_OIDC_CLIENT_ID=<application-id>
RADAR_OIDC_GROUPS_CLAIM=groups
RADAR_OIDC_GROUP_MAP={"<group-id-of-radar-admins>": "admin", "<group-id-bga>": "site:bga:analyst", "<group-id-bgk-linux>": "team:bgk:linux:analyst"}
```

```sh
docker compose up -d api
```

The login page then offers "Sign in with your company account" above the local sign-in.
IdP accounts are new accounts: grant their site and team roles through the group map
(refreshed at every sign-in) or under Sites. A group for a site or team that does not
exist (yet) is skipped and logged. Then deactivate the local accounts that are no longer
needed, and keep one local admin for when the IdP is unavailable.

## 10. Backups

```sh
cat > backup.env <<'EOF'
BACKUP_DIR=/srv/backup/radar
BACKUP_GPG_RECIPIENT=radar-backup@bgk-it.de
BACKUP_KEEP_DAYS=30
EOF
chmod 600 backup.env
gpg --import radar-backup-public.asc        # the recipient's public key, in root's keyring
cp systemd/radar-backup.service systemd/radar-backup.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now radar-backup.timer
systemctl start radar-backup.service && journalctl -u radar-backup.service -n 1
# backup written: /srv/backup/radar/radar-20261023T021912Z.dump.gpg (... bytes)
```

### Restore a backup

On the machine holding the private key, decrypt; on the host, restore:

```sh
gpg --decrypt radar-<timestamp>.dump.gpg > radar.dump
docker compose stop api worker worker-egress
docker compose exec -T db sh -c 'PGPASSWORD="$(cat /run/secrets/db_owner_password)" \
    pg_restore -h 127.0.0.1 --username=radar_owner --dbname=radar --clean --if-exists --no-owner' < radar.dump
docker compose up -d --wait
shred -u radar.dump
```

On a new host, start the stack once before restoring (`docker compose up -d --wait`): the first
start creates the `radar_app` role and the schema, which the dump's grants and `--clean` need;
`pg_restore` then prints nothing and exits 0, and the next `migrate` reports "schema up to date".
Signed-in sessions are part of the dump, so people stay signed in across a restore.

Rehearsed 2026-10-29 on a throwaway stack (`make smoke --keep`): `scripts/backup.sh` with a test
key, then both restores, into the database the backup came from (after deleting its software and
teams) and into a fresh volume; row counts and contents were identical to the state before the
backup, the API answered with the old session, `check-schema` matched, and the app role could
read and write.

## 11. Import the software from Rapid7

Every day at 05:00 (Berlin time) the radar downloads the software of all machines from the
Rapid7 Bulk Export, keeps each site's share and forgets the machines: no host name, IP
address or machine ID is stored. A new site stays empty until it has asset groups.

**Updates keep the entry** (built 2026-11-08, migration 0025): when an import no longer sees an
entry but sees the same product on the same platform and exposure with another version, that
is the same software, updated (or downgraded): the entry keeps its row, its teams, its findings
and their triage. The matching after the import resolves the findings the new version is not
affected by with "updated to <version>" and keeps the rest with status, justification and
history; only a CVE that applies to the new version and did not apply to the old one is news.
Before, an update resolved every finding as "software removed" and raised the ones still
applying as news on a new entry, and the triage was lost. The import report counts these as
*updated*; the entry remembers the version it replaced. Entries by hand already behaved this
way, since a changed version keeps the entry.

1. **Key.** Rapid7 allows exports only with an organisation key or a platform
   administrator's user key (insight.rapid7.com → Administration → API Key Management),
   since every export covers the whole organisation. Create a key of its own for the radar,
   so it can be revoked without touching the r7ivm stack. Only worker-egress gets it:

   ```sh
   read -rs RAPID7_KEY && printf '%s' "$RAPID7_KEY" > secrets/rapid7_api_key && unset RAPID7_KEY
   docker compose up -d --force-recreate worker-egress
   ```

   The region is `eu`; a different one goes into `.env` as `RAPID7_REGION`.
2. **First import.** As admin: **Rapid7 import → Sync now**. Rapid7 needs several minutes to
   prepare the exports. The run then shows the machines and installations, and the asset
   groups appear in the list below it.
3. **Sites.** **Sites → Rapid7** per site: choose the asset groups that make up the location
   (dynamic groups, e.g. by IP range or domain). The preview shows the machines, how many
   have a software list (agent or credentialed scan), and machines that would also belong
   to another site.
4. **Teams.** **Sites → Teams → Groups**: the asset groups whose machines' software a team
   owns. Site owners choose among the groups found on their site's machines.
5. **Exposure.** **Rapid7 import**, in the list of asset groups: mark the groups that stand
   for internet-facing, DMZ or internal machines.

Changes to sites, teams and exposures take effect at the next import (05:00, or Sync now).
A changed exposure moves the software to it: the entries stay, with their findings and triage.
When admins mark groups anew, the matching after that import brings no news of the software
that moved (no wave of "new", no P1 mail because a machine counts as DMZ now); an accepted risk
stays accepted. A machine that goes into such a group later is news as before (log line
`rapid7.exposure_moved`, with `remapped` true or false).
A site's first import is its baseline. If a site's groups suddenly match no machines, or
less than half of the last import's although nobody changed them, the radar keeps the
previous software and shows why under Sites → Rapid7 and on the Software page; usually a
group was renamed in Rapid7. Choosing fewer groups yourself shrinks the site; software of
the machines left out disappears after three imports.

Check: `docker compose logs worker-egress | grep rapid7` shows `rapid7.fetch_started`, and
`docker compose logs worker | grep rapid7` shows `rapid7.import_done`. The **Software** page
lists each site's software. The import also counts which CVEs InsightVM found on each site's
machines (step 14).

## 12. The vulnerability data

The radar keeps four feeds current on its own: CVE List V5 every hour (at :50), NVD every
two hours (at :05), CISA KEV every hour, FIRST EPSS every six hours. worker-egress downloads
them and stores the records as delivered; the worker without internet access then turns them
into vulnerability data. The **Lookup** page shows what the radar knows about any CVE.

The **Sources** page lists the vulnerability feeds and how they are doing. A feed is *stale*
after twice its interval without a successful run, and *failing* after three failed runs in a
row, or as soon as a feed that never succeeded fails. *Running* marks a run in progress; the
first run of CVE List V5 takes about 12 minutes.

1. **GitHub token (recommended).** The CVE releases come from `api.github.com`, which allows
   60 requests per hour per address without a token, shared with every machine behind the
   same outbound address. A token raises this to 5,000. It needs no permissions: on GitHub,
   preferably with a team account, Settings → Developer settings → Fine-grained tokens,
   "Public repositories (read-only)". Store it, and recreate worker-egress:

   ```sh
   read -rs GITHUB_TOKEN && printf '%s' "$GITHUB_TOKEN" > secrets/github_token && unset GITHUB_TOKEN
   docker compose up -d --force-recreate worker-egress
   ```

2. **NVD API key (recommended).** NVD's API answers 5 requests per 30 seconds without a
   key and 50 with one; with a key the NVD feed pauses less between pages. Request one at
   <https://nvd.nist.gov/developers/request-an-api-key>, preferably for a team mailbox; NVD
   emails a link that activates it. Store it the same way, and recreate worker-egress:

   ```sh
   read -rs NVD_API_KEY && printf '%s' "$NVD_API_KEY" > secrets/nvd_api_key && unset NVD_API_KEY
   docker compose up -d --force-recreate worker-egress
   ```

   Only worker-egress gets it, and it goes only to `services.nvd.nist.gov`.

3. **The first load.** The first CVE List V5 run loads the whole list: the midnight baseline
   (640 MB, about 414,000 records) and the day's changes. It takes about 12 minutes: some 7
   for downloading and storing, about 5 for the normalisation on the worker. It needs about
   1.5 GB of free space for the staging volume while it runs, and the database grows by
   about 2.5 GB (raw records about half of it). To start it at once instead of at :50: as
   admin, **Sources → CVE List V5 → Run now** (the same for the other feeds).

4. **NVD.** NVD adds its own CVSS scores where a CVE record has none (mostly older CVEs), and
   its CPE configurations: the products and versions it found affected, also for CVEs whose
   records name none ("n/a"). Since April 2025 NVD analyses only part of the new CVEs; for
   those the CVE record stays the source. Its first run reads NVD's whole list, about 414,000
   records in pages of 2,000. NVD answers slowly, about 40 seconds a page, so this takes about
   two and a half hours, then about 5 minutes of normalisation on the worker; the database
   grows by about 0.7 GB. The run saves its progress as it goes: one that fails or is interrupted resumes
   where it stopped. Its progress, every 20 pages:

   ```sh
   docker compose logs -f worker-egress | grep --line-buffered nvd.walk
   ```

   Later runs read what NVD changed since the last one: mostly one page, a few seconds.

   What it brings, on the BGA test data: the findings go from 11,025 to about 138,000, about
   122,000 of them Google Chrome. The site's machines run Chrome 138 to 146, and each of these
   versions lacks the fixes for 2,700 to 3,500 CVEs; 228 of these findings are P1 (exploited,
   per CISA's SSVC). The radar missed them so far: Google's CVE records name the fixed version
   twice ("version" and "lessThan" both 152.0.7977.65), by the letter of the CVE schema an empty
   range. NVD states the range, and the CVE list's normaliser now reads such records as
   "below the fix" (6,038 CVEs, also Ivanti's, Microsoft's, JetBrains', Ubiquiti's). 820
   findings resolve, mostly Adobe Reader: NVD's ranges show the installed versions unaffected
   where Adobe's records left it open. NVD statements without versions (a product "in all
   versions" for a CVE of 2007) make no finding. All of this is baseline: no mail.

Check: **Sources** shows the four feeds `ok`; while a run works, its feed also shows
*running since …*, and a feed that never succeeded shows `failing` with its error from the
first failed run on. `docker compose logs worker | grep normalize.finished` shows the records
each run normalised; **Lookup** finds `CVE-2024-3400` with its CVSS score, KEV entry and EPSS
score, and `CVE-2014-0160` with NVD's scores and "NVD: Analyzed".

A restart of a worker in the middle of a run (an update, `--force-recreate`) does no harm:
within about 7 minutes the worker puts the interrupted job back in the queue, the run is
marked *interrupted*, and the feed runs again. An interrupted run counts as a failed one: a
feed that has not succeeded yet shows `failing` with "interrupted: the worker stopped during
the run" until the repeated run succeeds; a feed that keeps getting interrupted (a worker
that runs out of memory, for one) shows `failing` after three of them.

The worker turns new records into vulnerability data by itself, also those stored before an
update brought a new normaliser. When an update improves a feed's normaliser (this one: CVE
List V5's), the worker normalises all of the feed's records again by itself, within a quarter
of an hour (CVE List V5: about 5 minutes); findings that brings are baseline, not news, however
many matchings run meanwhile. One that stops short (a failed job, an update that stops the
worker) starts again; until it is done, the feed brings no news. A feed's first load is
normalised once its run has finished (NVD's walk: about two hours). To apply improved rules to
all records already stored (no download needed), queue it for the worker and follow it:

```sh
docker compose exec worker bgk-vuln-radar normalize all
docker compose logs -f worker | grep normalize.finished     # CVE List V5: about 5 minutes
```

## 13. Distro advisories and findings

Three more feeds keep the Linux distributions' own advisories current, every six hours:
**Ubuntu (OVAL)**, **Oracle Linux (OVAL)** and **AlmaLinux (OVAL)**. They name the packages
as Rapid7 reports them and say which version fixes which CVE, or that there is no fix yet.
Each fetches only the releases on the sites' machines (from the platforms of the software:
Ubuntu 22.04 and 24.04, Oracle Linux 9, AlmaLinux 9 today), one file of 1 to 13 MB per
release, and only when it changed. Ubuntu takes about two minutes per release to store and
normalise, the others seconds. A release without a file (one older or newer than the radar
knows) shows as a problem of the run on the **Sources** page; the other releases go on.

The radar then matches every site's software against the vulnerability data: after each
normalisation that changed something, after each Rapid7 import, and daily at 05:30 UTC as a
safety net. Each site is matched by a job of its own, a batch of its software at a time
(step 32): a small site takes seconds, the largest minutes. Its results are the **Findings**: per site,
most urgent first (P1 to P4: KEV, EPSS, CVSS, exposure), with "why it matched" for each.
**By software** shows them per software entry with the version to update to: an outdated
Chrome has thousands of findings, which one update resolves; a click lists its findings.
Team members see the findings of their teams' software. **Lookup** shows for any CVE which
of your software it affects. The first matching of a site's software is its baseline: those
findings are listed, never alerted.

What the matching does, in short (docs/PLAN.md, section 4, has the reasons):

- Distro packages are compared only with their distribution's advisories for the machine's
  release, never with upstream version ranges (the distributions backport fixes). Debian
  packages are not matched yet: Debian's advisories name source packages, and the radar
  does not have Debian's package index yet.
- A kernel counts once, by its image, and only the newest installed version of each kernel:
  older ones are mostly left over after updates; whether a machine still runs one is
  Rapid7's question.
- A CVE that the distribution rates low or negligible and has no fix for makes no finding,
  unless it is in KEV. A fix or a higher rating brings it in.
- A CVE rated higher without a fix is a probable finding, and news like any other (decided
  2026-10-27: an open state must not go unnoticed). Canonical's data does not say whether
  Ubuntu has not checked it yet, confirmed it, or put it off: its file for 22.04 calls all
  21,124 such package entries "might be affected and may need fixing". The Findings filter
  **Fix** (*fix available*, *no fix yet*) and the radar's tile *no fix yet* set them apart;
  when the distribution ships the fix, the news says *fix available*, with the version.
- Other software (applications, appliances) is identified by its name: the site's mapping
  rules, the radar's alias list, then the products the CVE records name under the same name
  once vendor words, bitness, language and version are set aside ("Adobe Acrobat Reader -
  Deutsch" is Adobe's "Acrobat Reader"). Step 15 has the details and the **Mapping review**.
- Windows itself: Rapid7 reports its feature update ("24H2"), which gives the build line
  (10.0.26100) but not the monthly update installed. Its CVEs are therefore *probable*, and
  only those of the last 60 days (about two Patch Tuesdays) or newly added to KEV make
  findings, each with the build that fixes it. After 60 days such a finding resolves
  ("Windows CVEs count for 60 days"): whether machines still lack the update is Rapid7's to
  check. The same holds for other Microsoft software where Microsoft's records name no fixed
  build ("https://aka.ms/OfficeSecurityReleases" for Microsoft 365 Apps): those CVEs make
  *probable* findings for 60 days.
- The browsers (Chrome, Edge, Firefox): their CVEs make findings for 60 days too, although
  the records name the fixed versions (step 33).
- **probable** means the product matches but its version cannot be decided: "might be
  affected, no fix yet", or a version less precise than the CVE record's, such as a Windows
  build line.

A perimeter firewall that filters by destination needs three more hosts for dcvmcp01:
`security-metadata.canonical.com`, `linux.oracle.com`, `security.almalinux.org` (see
[Firewall requirements](#firewall-requirements)). The update can go in before the rules: until then the three feeds show `failing` (a connection error,
retried every six hours) and everything else works. Once the rules are in place, **Run now**
each of them; the findings their first data brings are baseline too, not news.

To run the feeds at once: as admin, **Sources → … → Run now**. The matching follows; to
queue one by hand and follow it:

```sh
docker compose exec worker bgk-vuln-radar match all                # or a site's slug
docker compose logs -f worker | grep match.finished
```

Check: **Sources** shows the three OVAL feeds `ok`; `match.finished` names the findings
per site; **Findings** lists them, and **Lookup** for a CVE in KEV that your distros fixed
(for example CVE-2025-41244 in `open-vm-tools`) shows "Your software".

## 14. Rapid7 coverage

For every finding the radar shows what Rapid7 knows of its CVE, in the **Rapid7** column of the
Findings page (with a filter, and the tiles "found by Rapid7" and "no Rapid7 check"):

- **detected**: InsightVM found it on so many machines, first on that date. Site owners and
  admins see the site's machines, team members their teams'.
- **check available**: InsightVM can detect it and has not found it there.
- **no check yet**: no Rapid7 check names the CVE. Here the radar's warning matters most:
  until Rapid7 adds a check, it is the only one. Admins see these CVEs of all sites in one
  list (step 31).

Two sources, both with the Rapid7 key of step 11:

1. **Rapid7 vulnerability content**, a feed on the **Sources** page, every six hours (at :25):
   InsightVM's checks with the CVEs they name, when Rapid7 added them, and the public exploits
   it knows (Metasploit modules, Exploit-DB entries). The first run reads the whole catalog,
   about 550,000 checks, in slices by modification date: about a quarter of an hour,
   normalisation included, and roughly half a gigabyte more in the database. Until then the
   Rapid7 column says *not loaded yet*. To start it at once: as admin, **Sources → Rapid7
   vulnerability content → Run now**. A check's exploits count for a CVE only where the
   check names that CVE alone: an advisory of several CVEs does not say whose its exploit is
   (decided 2026-10-27). InsightVM's lists of the CVEs a platform is *not* affected by
   (`linuxrpm-rhsa-rhel9-family-unaffected-vulns`, 12,434 CVEs, with the exploits of all of
   them) are left out: they are no checks. The update of 2026-10-27 makes the worker read
   Rapid7's content again by itself (a few minutes, no news); the matching after it lowers
   about 9,300 findings that a borrowed exploit had made P2, without events.
2. **Detections**, from the daily Rapid7 import of step 11. It also downloads the export's
   `asset_vulnerability` table (six files, about 360 MB a day; the staging volume needs about
   0.4 GB more while the import runs) and keeps, per site, team and CVE, only the number of
   machines, Rapid7's checks and the first-found time. The proof and host data are never read,
   and the files are deleted after the import, as before. The first detections come with the
   first import after the update (05:00, or **Rapid7 import → Sync now**).

Two more feeds need no key; both run every hour and download only when something changed:

3. **Metasploit modules** (at :35): the framework's module list from GitHub
   (`raw.githubusercontent.com`, 11 MB, updated almost daily). Of each module that names a CVE
   (about 3,100 of 7,200) the radar keeps its name, type, rank, whether it can check a target
   without exploiting it, and the CVEs. A new module shows up here before Rapid7's content
   names it.
4. **Rapid7 blog (emergent threats)** (at :15): the blog's RSS feed (`www.rapid7.com`, the
   latest 20 posts). It keeps the *Emergent Threat Response* posts (Rapid7's write-ups on
   vulnerabilities that are exploited or about to be) and Rapid7's own disclosures: title,
   link, date and the CVEs they name, never the text. Other posts (Metasploit wrap-ups, Patch
   Tuesday, product news) are skipped.

What it changes:

- A CVE that InsightVM finds on the machines of the teams that own the software (of the site,
  for software no team owns) makes the finding **confirmed by Rapid7**; "Why it matched" names
  Rapid7's checks.
- A public exploit makes a finding at least **P2** ("public exploit (Metasploit)"): an
  Exploit-DB entry, or a Metasploit exploit or auxiliary module. Post modules do not count:
  they need a session on the target first.
- An Emergent Threat Response post makes a finding at least **P2** ("Rapid7 emergent threat
  response").
- The finding's detail and **Lookup** list the modules with their type, rank and check, and
  the posts with a link to the blog. Exploit code is never linked.
- For Windows (step 13), "detected" tells on how many machines a recent update is still
  missing; Rapid7's own findings track it from there.

After the update, the two feeds start at their next :15 and :35, or at once with **Sources →
… → Run now**; the matching follows, and some findings move up to P2 (on the BGA test data:
5 findings, for 3 CVEs with a Metasploit module).

Check: **Sources** shows *Rapid7 vulnerability content*, *Metasploit modules* and *Rapid7 blog
(emergent threats)* `ok`; **Lookup** for `CVE-2021-44228` shows Rapid7's checks and its
Metasploit modules ("auxiliary module · rank normal" for the Log4Shell scanner); after the
next import, `docker compose logs worker | grep rapid7.import_done` shows `detections=` with
the rows read, and the Rapid7 column of the findings is filled.

## 15. Identity resolution and the mapping review

Rapid7 names software as Windows' uninstall entries do ("Adobe Acrobat Reader - Deutsch",
"Intel(R) Management Engine Components", "Python 3.14.3 (64-bit)"), CVE records as their
publishers do ("Acrobat Reader", "Intel(R) Management Engine", "CPython"). The radar brings
both into one form and identifies each software entry (docs/PLAN.md, section 3):

1. by the site's **mapping rules**, made on the **Mapping review** page;
2. by the radar's **alias list** for the few products the names cannot bring together:
   Python's installer ("Python 3.14.3 (64-bit)", version 3.14.3150.0, and "Python 3.11.0 Core
   Interpreter") is CPython 3.14.3 and 3.11.0, its other parts ("pip Bootstrap", "Standard
   Library") need no matching of their own; Office from Microsoft 365 is Microsoft 365 Apps;
   MSXML is Microsoft XML Core Services; Edge is Chromium's ("Microsoft Edge (Chromium-based)",
   NVD's `edge_chromium`), not the EdgeHTML browser of Windows 10 that the plain name met (since
   2026-10-27; the matching after that update brings Edge's findings as baseline);
3. by the products the CVE records name under the same name, then under the name without its
   version ("MySQL Server 8.0" → "MySQL Server");
4. not at all: the name goes to the review. Names without a vendor (browser extensions) are
   never identified by the name alone.

Of entries that are one product and version on one platform and exposure (Python's bundle and
its Core Interpreter), one keeps the findings.

A CVE record limited to other systems does not apply: Microsoft's `office_365` is Office for
Mac, whose builds (16.114…) would make every Office on Windows (16.0…) look old. The radar
builds its list of product names by itself from the CVE list (about 110,000, a few seconds)
after each change of it and at the first matching after this update.

**After the update**, read all stored CVE records once more. This update reads more of them:
the platforms of CPE names, ranges written as comparisons (">=4.0.0, <4.0.6"), "before
version 23.20.0", and it no longer counts versions after all listed ones as affected where a
record's default says so (Adobe's records). It takes about 5 minutes, and the matching follows:

```sh
docker compose exec worker bgk-vuln-radar normalize all
docker compose logs -f worker | grep -E 'normalize.finished|identity\.|match.finished'
```

Expect many more findings: on the BGA software list of 2026-10-22 about 10,700 instead of the
2,200 the plain names found. Most are true: Firefox 88 and 95, Chrome 109, Office LTSC 2021
builds without the September and October updates, MySQL 8.0.32, Python 3.11. Findings that
only the new identification brings are baseline, not news; so are those of a new mapping rule.

The **Mapping review** page has three tabs:

- **Unmapped entries**: software names that name no known product, most installations first.
  **Map** searches the products of the vulnerability data, starting with the software's name
  (every word must appear; remove words to widen it); **Ignore** marks names that need no
  matching (browser extensions, Windows app packages, drivers without CVEs); the box in the
  header selects a whole page to ignore at once. For a product no CVE record names yet (Citrix
  Workspace Environment Management), **Map → Product name to watch for** takes the name off the
  list and matches it as soon as a CVE record names the product. The page suggests nothing by
  itself: guesses by name likeness were mostly wrong on BGK's software.
- **Rapid7 finds, radar doesn't**: CVEs InsightVM finds on the site's machines that the radar
  has no finding for, because no software of the site is mapped to the product they name.
  **Map a name** searches the site's unmapped names. Distro packages and Windows itself are
  left out.
- **Rules**: the site's decisions, with who made them; a rule can be deleted there.

A rule holds for every entry of the name in the site, also in later imports, and the site's
matching starts at once. Analysts and owners of the site decide about every name, analysts of
a team about the names of their team's software; team members see their teams' names only.
The queue is refreshed after each matching.

Check: `docker compose logs worker | grep identity.` shows `identity.product_names products=…`
and, per site, `identity.review unmapped=… gaps=…`; **Mapping review** lists the unmapped
names, and **Findings → Why it matched** says "identified by the site's mapping rule" where a
rule decided.

## 16. E-mail: the digest and the P1 mails

Nobody gets mail unless they ask for it:

- **Each user** switches it on for themselves: account menu (their name, top right) →
  **E-mail notifications**. For each site they have a role in, and each of their teams: the
  **digest** and **P1 mails**, each on or off, and the language of their mails, English or
  German (Deutsch); **Preview** shows the digest as it would go out now. Mail goes to the
  address of their account: from the IdP, or the one an admin entered for a local account.
  Someone who loses access to a site or team gets no more of its mail.
- **Shared mailboxes:** a site's owners add addresses for the site or for a team, each with
  the language of its mails: **Sites → Mail**. A team's mail covers the team's software only.
  The same page lists the recent mails, with how sending went.

What goes out:

- **The digest**, Monday to Friday at 07:00: the news since the last one (Monday's covers the
  weekend, at most a week): findings that are new, back again, raised to P1 or P2, or with a fix
  available now (section 20). P1 and
  P2 are listed by software entry, under the most urgent priority of each: product, version
  and platform, how many CVEs (by priority, where they differ), the version to update to (the
  highest fix of these CVEs, with the distribution's advisory naming it) or "no fix yet" where
  the distribution has none, the first five CVEs with why, and a link to the entry's news in the
  radar (one CVE: with its title and a link to it). The links show the news since the digest's
  start; the chip **News since …** above the list, closed, shows all of the entry's findings.
  Oracle's Firefox update of 2026-10-26 (48 CVEs) is one entry per Firefox, not 48 lines each.
  The binary packages of one Ubuntu source package are one entry, each CVE once (MariaDB's nine
  packages: *mariadb … · 9 packages*); its link shows the findings of all of them (a chip
  names the source package). The software entries of one product that the same update settles
  are one entry too (*Google Chrome · 91 software entries, 62 versions*, step 34). The totals
  at the top still count findings, one per package and per software entry.
  P3 and P4 counted; resolved findings counted. No news: no mail.
- **A P1 mail**, within minutes of the matching that finds it: a finding of a vulnerability in
  KEV or exploited (CISA SSVC), listed the same way. It is in the next digest too.
- News is what changed: the baseline of a site, a feed's first load (NVD's, say) and a score
  given to an old CVE bring none.

Set up, once the relay is there (the BGK mail ticket):

1. In `.env` (`.env.example` lists them):

   ```sh
   SMTP_HOST=smtp-relay.bgk-it.de        # the relay; unset: no mail
   # SMTP_PORT=25                        # default 25, or 465 with SMTP_SECURITY=ssl
   # SMTP_SECURITY=starttls              # starttls (default) | ssl | none
   # SMTP_USERNAME=svc-radar             # only if the relay wants a login
   MAIL_FROM=Vulnerability radar <vulnerability-radar@bgk-it.de>
   EGRESS_ALLOW="10.150.1.25:25"         # the relay's ip:port (step 7)
   ```

   The relay's password, if it wants a login, goes into `secrets/smtp_password`; the CA bundle
   of its certificate, if an internal CA issued it, into `secrets/smtp_ca` (both stay empty
   otherwise). Whoever runs the relay has to accept mail from dcvmcp01 (10.150.118.228) for
   the recipients' domains, from the sender in `MAIL_FROM`.

   A relay reached by its IP address whose certificate names its domain (the BGK relay at
   10.254.5.20 presents the wildcard certificate for `*.bg-kliniken.cloud`, issued by Sectigo)
   fails the certificate check, because the IP is not in the certificate. Rather than switching
   verification off, name the host the certificate is checked against: `SMTP_TLS_HOSTNAME=smtp.bg-kliniken.cloud`
   (any name the certificate covers). The connection still goes to `SMTP_HOST`; the chain is
   checked against the system's CAs as usual.

2. Apply it:

   ```sh
   systemctl stop radar-egress-firewall && systemctl start radar-egress-firewall   # EGRESS_ALLOW
   docker compose up -d --force-recreate worker-egress api
   ```

3. Test the relay (from worker-egress, the container that sends):

   ```sh
   docker compose exec worker-egress bgk-vuln-radar mail test you@bgk-it.de
   # sent
   ```

   A failure names its cause, for example `ConnectionRefusedError` (the relay, `EGRESS_ALLOW`)
   or `SSLCertVerificationError` (`secrets/smtp_ca`).

**Wording and layout** are templates, with the radar's own in
`backend/src/bgk_vuln_radar/notify/templates/`:

- `words.en.j2` and `words.de.j2`: every sentence and name of the English and the German mails
  (priority names, weekdays, the German words for the reasons of a priority).
- `digest.subject.j2`, `digest.txt.j2`, `digest.html.j2` and `alert.*.j2` (the P1 mail):
  subject, text and HTML of either, the same for both languages; `software.txt.j2` and
  `software.html.j2` list the software entries in both (`findings.html.j2`, the findings one by
  one, is kept for copies made before 2026-10-27).

To change one without a new release, copy it into `mail-templates/` next to
`docker-compose.yml` and edit the copy; a file there takes precedence over the radar's own of
the same name, and updates keep the folder. Changes count from the next mail on, no restart
needed (only the first time, if the folder did not exist yet: `docker compose up -d
--force-recreate api worker-egress`). Check a change before the next digest goes out:
**Preview**, or `docker compose exec worker-egress bgk-vuln-radar mail digest bga --language
de`; a broken template is named there (and a digest that fails on it is logged under **Sites →
Mail**). Templates are Jinja2, sandboxed; the HTML versions escape what they print.

The HTML templates import the wording as `words.<language>.html.j2`, which is the file
`words.<language>.j2` read as an HTML template (there is one file per language, also in
`mail-templates/`). That is what escapes a value the wording inserts ("update to <version>", a
site's name in the last line): until 2026-11-27 the HTML part of the digest and the P1 mail
printed those as they came, and a fixed version comes from a feed. **A copy of `digest.html.j2`,
`alert.html.j2` or `news.html.j2` in `mail-templates/` has to import that name too**; with the
old line (`"words." ~ language ~ ".j2"`) it still works and still does not escape them.

A copy keeps what the radar's file said when it was copied: compare it with the new one after
an update (`diff mail-templates/words.de.j2 backend/src/bgk_vuln_radar/notify/templates/`).
A copy of a `words` file made before 2026-10-27 lacks the words of the software entries
(`vulnerabilities`, `update_to`, `no_fix`, `more`, `more_software`, before `alert_heading`);
add them from the radar's file, or the preview names the first one missing. One made before
2026-12-09 lacks `software_entries` (after `packages`): the mail then names a product without
the number of its software entries (step 34).

```sh
mkdir -p mail-templates
cp backend/src/bgk_vuln_radar/notify/templates/words.de.j2 mail-templates/
nano mail-templates/words.de.j2
```

Check: a user switches the digest on for a site, **Preview** shows its text; the next weekday
at 07:00 **Sites → Mail → Recent mails** shows it *sent*, or *nothing new*.
`docker compose exec worker-egress bgk-vuln-radar mail digest bga` prints a site's digest as it
would go out now (`--team windows` for a team's, `--language de` in German).

## 17. Triage

What the site's people decide about a finding (decided 2026-10-27). The update brings
migration 0016, which `install-update.sh` applies like every migration; nothing to configure.

- **Statuses:** *new* → *acknowledged* → *in progress* → *mitigated* or *not affected*, or
  *risk accepted*. *Not affected* and *risk accepted* need a reason. *Resolved* stays the
  radar's: it follows the software.
- **Who:** analysts, for the software their teams own; the site's analysts and owners for all of
  the site; viewers only read. Only the site's owners (admins are owners of every site) accept a
  risk, until a review date at most six months ahead. The day after it, the finding is open again
  and the next digest names it (*risk acceptance ran out*), without a P1 mail. News that raises a
  finding with an accepted risk to P1 or P2 (new in KEV, a new exploit) ends the acceptance at
  once; the digest and the P1 mail report the raise.
- **Where:** in a finding's panel (**Triage**); for several at once, the check boxes of the
  **Findings** list; for all open findings of a software entry, **Set status** in **By
  software**. Each change is in the audit log (`finding.triage`), with who, the findings and
  the reason; the finding shows who set its status and when.
- **What changes in the lists:** **Open** is what is still to be dealt with (new, acknowledged,
  in progress); **Settled** what triage settled; the counts at the top are the open ones.
  Settled findings drop out of the mails, news from before the decision included; a matching
  never undoes a status (only *resolved*, when the software no longer has the vulnerability, and
  a finding that applies again later starts afresh as *new*).

Check: as an analyst, open a finding, set *acknowledged* with a reason: the panel shows your
name and the time, and **Open** still lists it; set *not affected*: it moves to **Settled**.

## 18. The radar

The start page: the news of the last 24 hours, or 48 or 72 hours, or 7 days. That is, findings
that are new, back again, raised to P1 or P2, or open again after an accepted risk ran out, by
software entry, the most urgent first: the digest's view, live, without waiting for a mail.
(Since 2026-12-09 the mails name a product once where the same update settles several of its
software entries, step 34; the radar still lists each entry, with its teams and its triage.)
What triage settled is left out. No migration, nothing to configure.

- **Tiles** count the news by priority, in CISA KEV, on internet-facing or DMZ software (section
  11, exposure), with a public exploit, with a fix available or detected by Rapid7 now (section
  20), without a fix yet from the distribution (section 13), and that InsightVM cannot detect
  yet (no Rapid7 check names the CVE: the radar's own early warning); a tile narrows the list,
  a second click shows all again. *Resolved* counts what the radar resolved in the window (the
  update is installed, the software is gone, the data changed). It narrows nothing, because the
  list holds open findings only: since 2026-12-03 it leads to the Findings page with exactly
  those findings (status *Resolved*, **Resolved since** the window's start, the team chosen;
  the API's filter is `resolved_since`). **By team** counts each team's news.
- **Each entry** shows the version to update to (with the distribution's advisory) or *no fix
  yet*, and its CVEs with what changed (*new*, *back again*, *raised from P3*, *risk acceptance
  ran out*, *fix available*, *detected by Rapid7*). The five most urgent are listed, as in
  the digest; **Show n more** opens the others (since 2026-12-09: an entry with hundreds of
  CVEs had pushed the entries after it off the screen). The page holds 50 of an entry at most;
  *all n of its news in Findings* leads to the rest. A CVE opens its panel, where an analyst
  triages it at once; what is settled leaves the radar. The packages of one Ubuntu source
  package are one entry (*9 packages*), as in the digest; each package's finding is triaged
  on its own.
- **All of it in Findings**, and an entry's link, open the findings list with the same news
  (**News since …**). Site-wide roles can narrow the radar to a team; team members see their
  teams' software only. The feeds' state stays at the bottom.

Check: the radar of the last 24 hours shows the news the digest preview shows (**E-mail
notifications** → **Preview**), by software entry; the preview has one entry where the radar
lists a product's entries one by one (step 34).

## 19. ENISA's EUVD and the Nuclei templates

Two more feeds (decided 2026-10-27), on the hosts the firewall already lets through
(`euvdservices.enisa.europa.eu`, `raw.githubusercontent.com`). The update brings migration 0017;
nothing to configure. Their first loads are baseline, not news.

- **ENISA EUVD** (every two hours): each CVE's EUVD ID, and since when ENISA lists it as
  exploited. Exploited in EUVD counts like CISA KEV: P1, "exploited (ENISA EUVD)" (today all of
  KEV and 16 CVEs more). ENISA limits the rate of requests, so the first load walks its 413,797
  records 300 pages a run, two seconds apart, and goes on in the next run: about a day and a half.
  A walk that ENISA throttles (403 or 429) ends that run early and goes on in the next one. **Lookup** finds a CVE by its EUVD ID too (`EUVD-2026-107265`) and
  links to ENISA's page; a finding's panel names its EUVD ID.
- **Nuclei templates** (hourly): ProjectDiscovery's template per CVE, 4,534 of them. A template
  is a public exploit like a Metasploit module: P2, "public exploit (Nuclei)". The panel lists it
  among the exploits by name, never as a link to its code.
- **Exploit-Index is not used:** its GitHub links' trust tier tells no exploits (its *Verified*
  repositories are mostly data mirrors, such as NVD's JSON feeds). Its firewall rule can go.

Check: **Sources** shows *ENISA EUVD* ok after each run of the walk, and *Nuclei templates* ok;
once the walk is through (`euvd.walk` reaches about 413,000), **Lookup** of `CVE-2026-109619`
shows its EUVD ID, and a CVE with a Nuclei template lists it under the exploits.

```sh
docker compose logs -f worker-egress | grep --line-buffered euvd.walk | cut -c1-200   # the first walk
```

## 20. News: a fix available, a detection by Rapid7

Two more kinds of news, as planned (built 2026-10-27). The update brings migration 0018; nothing
to configure.

- **Fix available:** a record now names a fix for a finding whose records named none (a
  distribution's advisory, or a CVE record's fixed version), from a feed the site's last matching
  had already: a feed's first load names fixes of years, which are no news. The digest and the P1
  mails name it (*fix available*), with the version to update to: time to plan the update.
- **Detected by Rapid7:** InsightVM finds a CVE on the site's machines that it did not find before
  (with the Rapid7 import that brings it). Only the radar names it, never a mail: the radar named
  the finding before, InsightVM confirms it now.
- Neither for settled findings; and neither hides other news: a finding that is new, back again
  or raised in the same window is named so.
- **The radar** counts both in tiles (*detected by Rapid7* where the site's Rapid7 data is
  loaded), next to the new tile *public exploit*: news about CVEs with a Metasploit module, an
  Exploit-DB entry or a Nuclei template. **By team** counts each team's news by priority, for
  site-wide roles and for members of several teams; a team's name narrows the radar to its
  software. Software of several teams counts for each; *no team* counts the rest (site-wide roles
  only). Members of several teams get the team filter too.

Check: the radar shows the tiles *public exploit* and *fix available*, and **By team** on a site
with teams. Fixes are news from the first matching after the update on (every two hours), as
feeds bring them.

## 21. Software Rapid7 does not see

What no agent or scan reports, appliances above all (NetScaler, firewalls, switches, OT): added
by hand, or imported as a list from a CSV file (built 2026-10-27). The update brings migration
0019; nothing to configure.

- **Who:** analysts of a team, for their team (each entry belongs to at least one of their teams);
  the site's analysts and owners for any team, or none (the site's owners then see it as
  unassigned). Viewers only read. Every change is in the audit log (`software.add`,
  `software.change`, `software.remove`, `software_list.import`, `software_list.remove`).
- **By hand** (**Software** → **Add software**): vendor, product, version, platform, exposure,
  installations, teams, notes, and a day to confirm it is still in use (half a year ahead; the
  list marks it once due). Several at once: paste `vendor;product;version` lines, or columns
  copied from a spreadsheet. Without a version, every CVE of the product is a probable finding.
  The same software added by two teams is one entry owned by both. Neither the Rapid7 import nor
  a list changes these entries; their pencil and bin change and remove them. While typing, the
  product field suggests the names the vulnerability data uses (vendor or product containing the
  words typed, most CVEs first, built 2026-10-29); a chosen name fills the vendor too, so the
  entry is found by its CVEs instead of landing in the Mapping review.
- **From a lookup or a finding** (built 2026-10-29): **Add to site** under each affected product
  of a CVE's lookup result and next to each product a BSI advisory names (the WID lookup,
  section 24), and **Add to another site** in a finding's panel, open the same form with
  the names filled in (and the finding's version), with a site to choose if the caller adds
  software in several. Shown only to people who may add software somewhere. The lookup's **Your
  software** refreshes itself every half minute, so the new entry's finding appears there once
  the matching has run, without reloading the page.
- **Lists** (**Software** → **Import a list**): a CSV file (comma, semicolon or tab; UTF-8 or
  Windows/Excel), read in the browser: the server gets the rows, never the file. The columns are
  found by their headers (vendor/Hersteller, product/Produkt/Gerät, version/Firmware, platform,
  exposure, installations/Anzahl) or chosen; platform and exposure apply to the whole file where
  it names none. The preview shows what is imported and which lines are left out, and why.
  Importing under a list's name replaces that list: what the file no longer names goes, with its
  findings; what it still names keeps its findings and triage. At most 5,000 rows a list.
- **Findings** follow within minutes (the site's matching starts at once), listed but no news:
  no mail and no radar for what someone has just added. News about them later is news as usual.
  Removing an entry or a list resolves its findings (*software removed*). A product the radar
  does not know under the name given appears in **Mapping review**, as Rapid7's names do.

Check: as an analyst of a team, **Add software** *Citrix* / *NetScaler ADC* with your version
and *internet-facing*; a minute later the entry's **Findings** link lists its CVEs (or **Mapping
review** lists the name), and the radar shows none of them as news.

## 22. Noise filters

Kinds of software Rapid7 reports that matching leaves out (built 2026-10-27). The update brings
migration 0020, which gives every site the defaults: Microsoft Store apps (Rapid7's type
"Application Management", family "Intune Store App": 405 entries with 5 findings on BGK's sites)
and browser add-ons. Nothing to configure.

- **Software → Noise filter** lists the site's kinds by Rapid7's type and family, with entries,
  entries with findings and findings; the site's owners tick what to leave out (a type without a
  family: all of it), others see the choice. Every change is in the audit log
  (`site.noise_filter`) and starts the site's matching.
- **Left out** means: the entries stay on the Software page, marked *noise filter*; matching
  skips them, so their findings resolve (*left out by the site's noise filter*) and the Mapping
  review does not ask about their names. Switching a kind back on brings its findings back
  without news.

Check: after the update the first matching resolves the Store apps' few findings; **Software →
Noise filter** shows *Application Management / Intune Store App* ticked.

## 23. Export of findings

**Findings → Export CSV** downloads the findings the filters select (the same as the list, most
urgent first; all pages, at most 100,000), for Excel in German: semicolons, decimal commas,
UTF-8 with a byte order mark, times in German time. Each row has a link to its finding.
Text that a spreadsheet would take for a formula (`=`, `+`, `-`, `@` at the start, from the
CVE data, say) gets a leading `'`. Each export is in the audit log (`findings.export`, with
the filters and the number of findings). No migration.

## 24. BSI CERT-Bund's advisories (WID)

A feed of BSI's Warn- und Informationsdienst (built 2026-10-27), on `wid.cert-bund.de`, which
the firewall lets through. No migration, nothing to configure.

- **What it brings:** BSI's advisories in CSAF, read through `changes.csv` of its public
  directory. About half name versions, as "<X" (X fixes it): "Securepoint UTM <14.1.9.2", or
  "Dell Secure Connect Gateway <5.36.00.16" for the Linux kernel's CVEs the appliance carries.
  Such a range decides a finding like a CVE record's; a product BSI names without a version
  decides nothing (as with NVD). The findings name the advisory, `WID-SEC-W-2026-…`.
- **The first load** walks all 14,337 advisories, newest first, 600 an hour, a second apart:
  about a day. Until it is through the feed counts as loading: what it brings is listed, not
  news. A limit (403, or 429/5xx after retries) ends a run early; the next goes on.
- **Not yet:** BSI's OpenPGP signatures are not checked (the documents come over TLS from
  BSI's host); **Lookup** does not resolve WID IDs yet.

Check: **Sources** shows *BSI CERT-Bund (WID)* ok after each run; the walk's progress:

```sh
docker compose logs worker-egress | grep -E "bsi_wid|ingest.finished.*bsi" | tail -5 | cut -c1-200
```

**Added 2026-10-29: lookup by advisory, links to BSI's portal.** **Lookup** takes a WID ID as
BSI's mails name it (`WID-SEC-2026-1437`) or as the CSAF document does (`WID-SEC-W-2026-1437`)
and shows the advisory: BSI's title, rating and summary, the products it names with versions, a
link to its page on BSI's portal, and its CVEs, each with the caller's open findings of it (the
software they see, as the lookup of a CVE counts them), so a BSI mail answers "does it affect us?"
in one step. A finding's panel links a BSI statement's advisory to the portal. No migration.

The Lookup page names a CVE's weaknesses after their IDs ("CWE-787 Out-of-bounds Write"; built
2026-11-08) from MITRE's catalogue, which ships with the UI (`scripts/cwe-names.py` refreshes it).
A weakness is the kind of flaw (Schwachstelle); the CVE is the vulnerability (Verwundbarkeit).

## 25. Microsoft's Security Update Guide (MSRC)

A feed of Microsoft's Security Update Guide (built 2026-10-27), on `api.msrc.microsoft.com`,
which needs its firewall rule (requested with gitlab.com). No migration, nothing to configure;
until the rule is in place, **Sources** shows the feed failing.

- **Edge:** in the CVE list, Chromium's CVEs name Chrome only. MSRC names *Microsoft Edge
  (Chromium-based)* with Edge's own fixed build (705 CVEs in October 2026; 154.0.4258.53 where
  Chrome's fix is 154.0.8037.92). Edge entries get these findings now, compared with Edge's
  version; an outdated Edge shows them with the version to update to.
- **KB articles:** for Windows releases the CVE records name the same builds, without the KB.
  MSRC adds it, and the radar, the mails and the export name it with the fix: *update to
  10.0.26100.9711 (KB5127648)*.
- Microsoft 365 Apps get a link instead of a build here as well: their findings stay probable for
  60 days. SQL Server, .NET, Office LTSC and the rest stay with the CVE records, which name the
  same builds.
- **Reading:** every six hours the list of monthly documents, then the documents of the last 12
  months that Microsoft revised since the last run (about 30 MB each, about 200 MB of memory
  while one is read). The first load reads the 12 months in one run, and is baseline, not news.

Check, once the rule is in place: **Sources** shows *Microsoft Security Update Guide (MSRC)* ok;
an outdated Edge has findings for Chromium's CVEs; a Windows finding's fix names a KB.

**Added 2026-10-29 (migration 0023): Microsoft's exploit status.** Each of Microsoft's own CVEs in
the documents says whether Microsoft has seen it exploited and publicly disclosed, and how likely
exploitation is. A CVE Microsoft has seen exploited is P1, "exploited (Microsoft)", like one in
KEV (KEV's or ENISA's word comes first where they have it). **Lookup** and the finding's panel show
the status. The status comes with the documents, so the feed's first run after the update (at :45,
within six hours) reads the 12 months once more, about 300 MB, revised or not; **Sources** then
shows the run with its records, and the matching after it may raise a few findings to P1: CVEs
Microsoft has seen exploited that are in neither KEV nor EUVD. Such a raise is news, and right. In
October 2026 Microsoft flagged one CVE of 3,327. To see the statuses once they are there:

```sh
docker compose exec -T db sh -c 'PGPASSWORD="$(cat /run/secrets/db_owner_password)" psql -q -h 127.0.0.1 -U radar_owner -d radar' <<'SQL'
SELECT count(*) AS statuses, count(*) FILTER (WHERE exploited) AS exploited,
       count(*) FILTER (WHERE publicly_disclosed) AS disclosed FROM msrc_status;
SELECT priority, count(*) FROM finding
 WHERE status IN ('new', 'acknowledged', 'in_progress') AND priority_reason LIKE 'exploited (Microsoft)%' GROUP BY 1;
SQL
```

## 26. Corrections from the spot-check of 2026-10-27

A sample of 64 open findings (`docs/PLAN.md`, matcher accuracy) found three patterns, and an
answer InsightVM already gives. No migration, nothing to configure. The CVE list's normaliser
improves: within a quarter of an hour of the update, the worker normalises its records again
(about 5 minutes). From the update on until that is done, what the CVE list brings is baseline,
not news, so the changes below send no mail.

- **Firefox and Thunderbird:** Mozilla's records list only the versions that fix a CVE
  ("unaffected from 156", "153.3 within 153.x"). The radar read the rest as not affected, so
  only NVD's ranges made findings: a new Mozilla CVE made none until NVD had analysed it (260 of
  the last 30 days had no NVD data), and the fix shown for Firefox 151 was ESR 153.3 instead of
  156. Now the versions below a listed fix are affected, with the fix of their own line, and the
  vendor's fix comes before NVD's everywhere a fix is shown.
- **Versions written "9.0.0.M1 to 9.0.17"** (Apache's older records, 32 findings, 9 of them
  P1/P2): read as ranges now. Tomcat 9.0.112 is no longer "probable" for CVE-2019-0232.
- **Fixed in the vendor's service** ("no customer action is needed": Cisco's Webex, 16
  findings): no finding where no version decides it.
- **Windows without the monthly update:** a probable finding resolves once InsightVM has had a
  check for its CVE for a week before the site's last Rapid7 import and finds it on none of the
  machines of the teams that own the software (354 findings, 32 of them P1/P2). Office and other
  Microsoft software without a fixed build alike. A CVE InsightVM has no check for stays: that is
  the radar's early warning. Should InsightVM find it later, the finding opens again.

Check, after the normalisation (`docker compose logs worker | grep normalize.finished`) and the
matching after it:

```sh
docker compose exec -T db sh -c 'PGPASSWORD="$(cat /run/secrets/db_owner_password)" psql -q -h 127.0.0.1 -U radar_owner -d radar' <<'SQL'
SELECT status_reason, count(*) FROM finding
 WHERE status_reason IN ('InsightVM checks it and finds it on none of these machines',
                         'the vendor fixed it in its service; no customer action is needed')
 GROUP BY 1;
SELECT count(*) AS mozilla_by_nvd_alone FROM finding f
 WHERE f.status IN ('new', 'acknowledged', 'in_progress')
   AND f.vuln_id IN (SELECT id FROM vulnerability WHERE assigner = 'mozilla')
   AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(f.evidence) x
                    WHERE x->>'feed' NOT IN ('nvd', 'rapid7_detections'));
SQL
```

About 354 and up to 16 resolved findings, and few or no Mozilla findings left that NVD decided alone.
An outdated Firefox's findings name a release (156) as the fix, not an ESR version.

### Second spot-check, 2026-11-08

64 open findings of the test site in five strata (confirmed P1/P2, confirmed P3/P4, probable,
distro advisories, Microsoft), checked against the CVE records, the distributions' advisories and
Ubuntu's tracker: 63 right. The probable rows were all Ubuntu packages the distribution lists as
affected without a fix yet (or not yet triaged), which is what *probable* means. The one miss: PHP
8.2.35 as a P1 for CVE-2024-4577, which PHP fixed in 8.2.20. PHP's record lists "8.1.*" below
8.1.29, "8.2.*" below 8.2.20 and "8.3.*" below 8.3.8 and keeps the schema's default "affected"
for everything else; the radar applied that default to 8.2.35. New rule: a version at or past
the fix of its own version line is not affected, whatever the default says (the default still
holds for lines the record does not name, such as an end-of-life 7.4). The next matching after
the update resolves such findings with "no longer affected". Before and after:

```sh
docker compose exec -T db sh -c 'PGPASSWORD="$(cat /run/secrets/db_owner_password)" psql -q -h 127.0.0.1 -U radar_owner -d radar' <<'EOF'
-- open findings that rest on a record's default "affected" (not all of them are wrong)
SELECT f.priority, count(*) FROM finding f, jsonb_array_elements(f.evidence) e
 WHERE f.status IN ('new', 'acknowledged', 'in_progress')
   AND e->>'note' = 'not in a listed range; the record''s default is affected'
 GROUP BY 1 ORDER BY 1;
-- after the first matching of the update: how many it resolved
SELECT count(*) FROM finding WHERE status = 'resolved' AND status_reason = 'no longer affected'
   AND resolved_at > now() - interval '1 day';
EOF
```

## 27. Exploit-DB

A feed of Exploit-DB's list of exploits (built 2026-10-29, once gitlab.com was let through). The
update brings migration 0021; nothing to configure. The first load is baseline, not news.

- **What it adds:** every entry that names a CVE (27,433 of 47,181 on 2026-10-29, 25,094 CVEs).
  Rapid7's content names Exploit-DB entries only for CVEs its checks name alone; this list has
  them all, and says what each entry does and whether OffSec's team verified it.
- **Priority** (decided 2026-10-27): an entry is a public exploit, P2 "public exploit
  (Exploit-DB)", like a Metasploit module or a Nuclei template. One of type *dos* only crashes
  the service: it is listed in the panel ("denial of service only, raises no priority") but
  raises nothing by itself. An entry OffSec has not verified counts and is marked "not verified
  by Exploit-DB".
- **Reading:** every six hours; the file (10 MB) is fetched only when gitlab.com reports it
  changed (ETag). The panel names entries by number and title, never as links to their code.

Check: **Sources** shows *Exploit-DB* ok; the next matching raises findings whose CVE has an
entry of a type other than *dos*; their panels list the entries. How many, before it runs (after
it, the second count is 0: they are P2 then; the query below the next one counts them afterwards):

```sh
docker compose exec -T db sh -c 'PGPASSWORD="$(cat /run/secrets/db_owner_password)" psql -q -h 127.0.0.1 -U radar_owner -d radar' <<'SQL'
SELECT count(*) AS entries, count(*) FILTER (WHERE NOT verified) AS unverified,
       count(*) FILTER (WHERE type = 'dos') AS dos_only FROM exploitdb_entry;
SELECT count(*) AS findings_to_p2 FROM finding f
 WHERE f.status IN ('new', 'acknowledged', 'in_progress') AND f.priority IN ('P3', 'P4')
   AND EXISTS (SELECT 1 FROM exploitdb_entry_cve c JOIN exploitdb_entry e ON e.id = c.exploit_id
                WHERE c.cve_id = f.vuln_id AND e.type <> 'dos');
SQL
```

After the matching: how many open findings owe their P2 to Exploit-DB (alone or with others), and
that the first load raised none as news (its raises are corrections):

```sh
docker compose exec -T db sh -c 'PGPASSWORD="$(cat /run/secrets/db_owner_password)" psql -q -h 127.0.0.1 -U radar_owner -d radar' <<'SQL'
SELECT priority, priority_reason, count(*) FROM finding
 WHERE status IN ('new', 'acknowledged', 'in_progress') AND priority_reason LIKE '%Exploit-DB%'
 GROUP BY 1, 2 ORDER BY 3 DESC;
SELECT count(*) AS raised_as_news FROM finding_event
 WHERE kind = 'raised' AND reason LIKE '%Exploit-DB%' AND at > now() - interval '2 days';
SQL
```

## 28. Microsoft Teams: P1 cards and the digest in a channel

Built 2026-10-29, once the channel's webhook was there. The update brings migration 0022. One
webhook serves every site; each card names its site. Decided: P1 cards and digest cards as
separate posts, one channel for all sites, in English.

- **A P1 card**, within minutes of the matching that finds new P1 findings of a site, and
  independent of the mails: how many, then each software entry with the version to update to
  (a product's entries together, as in the mails: step 34),
  up to three CVEs with why, and links into the radar. P1 events older than a day get no card
  (the digest has them); without a webhook they wait for one that long.
- **A digest card**, Monday to Friday at 07:00: the news of each site since its last digest
  card (Monday's covers the weekend, a week at most): the counts by priority and resolved, then
  P1 and P2 by software entry, ten per priority at most, the rest linked. Nothing new: no card.
- The channel is whoever set up its workflow asked for: the radar posts there without any
  subscription. The mails stay as they are (step 16): opt-in, per person and shared mailbox.

Set up:

1. In Teams, the channel's owner adds the workflow **Post to a channel when a webhook request
   is received** (Workflows app) and copies its URL. The URL carries the signature that lets
   anyone post: it is a secret. Put it into `secrets/teams_webhook` on the host, never into
   `.env` or a ticket:

   ```sh
   umask 077; printf '%s' 'https://....logic.azure.com/...' > secrets/teams_webhook
   chown 10010:10010 secrets/teams_webhook; chmod 400 secrets/teams_webhook
   ```

2. The webhook's host must be reachable from worker-egress through the proxy (the firewall
   table above): the host of the URL, `prod-….westeurope.logic.azure.com` or
   `….environment.api.powerplatform.com`.

3. Apply and test (from worker-egress, the container that posts):

   ```sh
   docker compose up -d --force-recreate worker-egress
   docker compose exec worker-egress bgk-vuln-radar teams test
   # sent
   ```

   A failure names its cause without the URL: `ConnectError` (the proxy or the firewall), or
   `HTTP 4xx` from the workflow: `WorkflowTriggerIsNotEnabled` with state `Suspended` means the
   flow is turned off; its owner turns it on in the Workflows app (Manage workflows). A webhook
   that was removed answers 404.

   If the URL ever ends up anywhere else (a log, a ticket, a chat), have the owner issue a new
   one (recreate the workflow or regenerate its URL), put it into `secrets/teams_webhook` and
   recreate worker-egress. Releases before 2026-10-29 logged each request's URL at INFO
   (httpx's own line); from this one on they do not.

Check: the test card arrives in the channel. The next matching with new P1 findings posts a
card per site (`docker compose logs worker-egress | grep teams.alert`); the first weekday
morning after, a digest card per site (`teams.digest`). What was posted, with how it went:

```sh
docker compose exec -T db sh -c 'PGPASSWORD="$(cat /run/secrets/db_owner_password)" psql -q -h 127.0.0.1 -U radar_owner -d radar' <<'SQL'
SELECT created_at, kind, status, counts, left(error, 120) AS error FROM teams_post ORDER BY id DESC LIMIT 10;
SQL
```

Without a webhook (an empty `secrets/teams_webhook`) nothing changes: no cards, no log.

Also in this update: **Sources** no longer flags "far fewer records than usual" for ENISA EUVD,
BSI WID and MSRC. Their first load walks thousands of records a run and later runs bring the
day's changes; the flag is for feeds that deliver a full list each time (KEV, EPSS, Exploit-DB).

## 29. The Findings page's counts: facts stored on the finding

Built 2026-11-08 after the first look at `pg_stat_statements` in production: the summary behind
the Findings page's tiles took 1.3 s on average for the site with 77,000 open findings, because
three of its counts looked up every finding once in KEV, in InsightVM's detections and in
InsightVM's checks. The update brings **migration 0024**: three columns on `finding` (`in_kev`,
`detected`, `rapid7_checks`), filled by the migration from the tables as they are, and written by
every matching from then on (also after a Rapid7 import, which queues a matching). The counts and
the KEV and InsightVM filters read them; the team view's detections stay per team as before.
Nothing to configure.

Check, a day after the update (the statistics restart with the database container):

```sh
docker compose exec -T db sh -c 'PGPASSWORD="$(cat /run/secrets/db_owner_password)" psql -q -h 127.0.0.1 -U radar_owner -d radar' <<'EOF'
SELECT calls, round(mean_exec_time)::int AS mean_ms, round(max_exec_time)::int AS max_ms
  FROM monitoring.pg_stat_statements
 WHERE query LIKE 'SELECT count(*) AS count_1, count(*) FILTER%' ORDER BY calls DESC LIMIT 3;
EOF
```

Expected: a few tens of milliseconds where it was 500–1,300 before. The other heavy statements of
that first look were pg_dump's (the backups) and the product-name rebuild after normalisations
(5 s each, about 30 times a day). Since 2026-11-08 the worker rebuilds the product names in full at
most every six hours; after the normalisations in between it only adds the products the new
records name that the table lacks, so a product's first CVE is still found at once
(`identity.product_names_added` in the worker's log, `identity.product_names` for the full rebuild).

## 30. News: what the IT security press writes about

Built 2026-11-23 (stage 1 of `cve-news-board.md`; migration 0026), stories without a CVE
2026-11-26 (stage 2; no migration), the mail the same day (stage 3; migration 0027). The **News** page tells people hourly what the IT security
press and BSI are writing about, with the links, so nobody has to read the sites themselves: an
**announcement** when three sites name the same CVE within the period shown (24 hours, 3 or 7
days, 4 weeks since 2026-12-03), or when BSI publishes an IT-Sicherheitsmitteilung (BITS); a **mention** below that for
one or two sites. Each entry links the CVE to the Lookup page and shows KEV, CVSS and EPSS, the
sites with their articles, and whether it concerns us: the caller's open findings per site, or
*not in any inventory* for admins (*none in your sites* for everyone else), which is the warning
for what nobody has registered. News never changes a finding's priority. **Site** at the top
(since 2026-12-03) narrows the page to what concerns one site: the CVEs it has open findings of
and the stories its software carries the name of; a BSI notice without a CVE concerns no site
and is not shown then. The choice is made in the browser, from what the page has loaded: it
costs no request.

**Four weeks, and what the articles cost.** Nothing deletes the articles: of each, the feed,
title, link, date and CVE IDs are kept, never its text, about 2 KB over `news_article`,
`news_article_cve` and `raw_record`. At 35 to 45 articles a day that is 2 to 3 MB for four
weeks and about 30 MB a year (measured 2026-12-03 on one run of the real feeds). The four-week
page is long, 500 to 1,000 entries, and takes the server about half a second; over a longer
period more CVEs reach three sites, so more of them are announcements. The mail is not
affected: it looks at the last four days.

**Stories without a CVE** (a breach, a campaign, a takeover) are entries too, when two sites or
more tell them **and software the viewer may see carries the story's name**; three sites make
an announcement. A breach at an authority, the doings of a gang, a company nobody here buys
from: the first day's board showed mostly those, and they are news, not the radar's (decided
2026-11-27, as for the mail the day before). Which headlines tell one story is read from the
headlines themselves (`backend/src/bgk_vuln_radar/news/stories.py`), on every request, so
nothing is stored and nothing needs migrating. At most 200 of the stories' names (`MAX_NAMES`
in `news/board.py`, those of the newest stories first) are looked up in the inventory per
request; since 2026-12-03 with one LIKE per name instead of one regular expression of all,
which took half a second on 60,000 software entries and now takes a tenth of that:

- Two headlines belong together when they share a **name** (a term written like one,
  "1Password", "CrowdStrike", "CIA", or a phrase with a name in it, "Entra Connect Health",
  that the headlines of the last thirty days hardly used), or two uncommon terms that are not
  one phrase, one of them a name, or two household names that rarely meet ("OpenAI" and
  "Cisco"). What is common (Microsoft, Chrome, the words of both languages) is told by how
  often the headlines used it; a list of the words every security headline uses covers the
  first weeks. Headlines more than three days apart are never one story. With fewer than seven
  days of headlines only names count.
- **Ordinary words never make a story.** A term the headlines write in lower case somewhere is
  a word of the language, however rare: on the first day "Wyoming uranium operation shuts down
  after cyberattack" and "Rackspace shuts down Spot cloud platform" stood together under
  "shuts down". What two headlines share has to contain a term that is never written in lower
  case.
- An entry carries the story's name ("1Password") and is headed by the newest headline with
  that name. Its badge names the sites whose software carries the name in vendor or product (a
  whole word; whole sites or the caller's teams' software, as with findings). Without such
  software there is no entry: an admin sees a story if any site has the software, everybody
  else if one of theirs has. Household names (Microsoft, Linux, Cisco) are not asked for:
  nearly every site has something of theirs.
- **Headlines join CVE entries.** An article that names no CVE (golem.de's and Bürger-CERT's
  feeds never do) joins a CVE's entry when its headline tells the story of an article about
  that CVE, marked **≈**, and counts as a site. An article that lists more than three CVEs is
  about something else than each of them: a headline telling its story makes a story with it
  and leaves the listed CVEs' entries alone.
- **Bürger-CERT joins, it does not count.** It notes every update of the products people use,
  so its notes are shown with the stories they belong to and are not one of the three sites.
- golem.de's sponsored items ("Anzeige: …") are left out.

A single site's article without a CVE is not shown: that is the site's own feed. The rule errs
on the side of not grouping: two languages share names, not words, so a story told without a
common name ("EU-Kommission", "European Commission") stays two articles and unseen.

- **The feeds** (source `news` on the Sources page, hourly at :40), defined in
  `backend/src/bgk_vuln_radar/sources/news.py`: heise Security, golem.de Security, BSI BITS,
  Bürger-CERT, BleepingComputer, The Hacker News, The Register (security), SANS Internet Storm
  Center, CISA advisories. Only guid, title, link, date and the CVE IDs of an article are
  stored, never its text. A feed that fails is reported as a problem of the run; the others are
  read.
- **Articles are read once** where the feed carries only a teaser without the IDs (heise,
  BleepingComputer, The Hacker News, BITS): one request per new article, the site's
  `robots.txt` respected, at least a second between requests to one host (or the crawl delay
  the site asks for), 2 MB at most, at most 60 articles per run (the rest follow in the next
  hour). The request carries the radar's User-Agent (`RADAR_HTTP_USER_AGENT`; set it to
  something that names the radar and a contact, e.g. `bgk-vuln-radar/0.1.0 (+mailto:…)`).
  The IDs are those of the article's text: not of scripts, navigation, side columns and
  footers, and not of links to the site's own pages (The Hacker News lists its trending
  stories, CVE IDs included, next to every article). An answer from another page than the
  article's (a consent or sign-in page) is not taken for the article. Articles linking to other
  hosts than the feed's own are listed, not read. A host that cannot be reached, for its
  `robots.txt` or for an article (a firewall rule still missing), is not tried again in that
  run; its articles wait for the next one, so a closed host costs one timeout per hour, not one
  per article.
- **Listed, not read:** golem.de sends every reader without its consent cookie to its consent
  page (tracking or the paid subscription), which is not the radar's to pass; its feed has
  teasers without IDs. Bürger-CERT's warnings name no CVE either. Both are stored with title
  and link and come onto the board by their headlines (stories without a CVE, above).
- **Firewall:** the hosts in the table at the top (step 7); until the rules are in place the
  source shows the sites as problems and the board stays empty.
- **Terms of use:** read once per site by whoever handles licensing; the fetching is
  text-and-data mining of lawfully accessible pages (§ 44b UrhG) without an opt-out in
  `robots.txt`, and nothing of the texts is kept.

Check after the first run: **Sources** shows `news` with records and no problems; **News** lists
what the last days brought (`hours=168` for a week). In the database, per feed what arrived and
what names a CVE (all nine feeds should be there; `read_in_full` only for the four sites and
BITS above):

```sh
cd /opt/radar && docker compose exec -T db sh -c 'PGPASSWORD="$(cat /run/secrets/db_owner_password)" psql -q -h 127.0.0.1 -U radar_owner -d radar' <<'EOF'
SELECT a.feed, count(DISTINCT a.id) AS articles, count(DISTINCT a.id) FILTER (WHERE a.text_fetched) AS read_in_full,
       count(DISTINCT c.article_id) AS with_cve, count(DISTINCT c.cve_id) AS cves, max(a.published)::date AS newest
  FROM news_article a LEFT JOIN news_article_cve c ON c.article_id = a.id
 GROUP BY 1 ORDER BY 1;
SELECT e.source_id AS feed, left(e.error, 150) AS error
  FROM ingest_error e JOIN ingest_run r ON r.id = e.run_id
 WHERE r.source = 'news' ORDER BY e.id DESC LIMIT 10;
EOF
```

**What the first days in production showed (2026-11-26)**, and what the release of that day
changed: Bürger-CERT answered 406 to the client's `Accept: application/json` (the feeds are now
asked for as feeds); The Register's feed redirects to `api.theregister.com`, a host that was not
allowed (allowed now, firewall rule to request); golem.de's articles were stored as unread
while the firewall still closed `www.golem.de`, and are a consent page anyway (not read any
more); The Hacker News' side column put its trending CVEs on every article (the IDs of the
article's text only); and a feed whose articles waited for the next run was not asked again
until it changed. After the update the articles the feeds still show (about 135) are read once
more over the next two or three hours, which corrects their IDs; older Hacker News articles
keep the wrong ones until they leave the board's seven days.

### The news mail

For those who ask: every hour within the mail hours, one mail with what the board announces for
the first time. Nobody gets it without switching it on.

- **Who.** Each user switches **Security news** on for themselves (account menu → **E-mail
  notifications**; the mail comes in the language chosen there). Admins keep shared mailboxes
  under **Administration → News setup**, each with its language. The relay and the sender are
  those of step 16.
- **What.** The CVEs three sites name and BSI's notices, each with its sites and up to five
  articles, a link to the Lookup page, and what the reader has of it: their open findings per
  site, or *not in any inventory* (*none in your sites* for those who do not see every site).
  **A story without a CVE is in the mail only where software the reader may see carries its
  name** (decided 2026-11-26: a breach at a product nobody here runs is on the board, not in
  the mail). CVEs that the very same articles name are one entry (an advisory with ten CVEs
  is one piece of news).
- **Shared mailboxes** have no rights in any site, whoever reads them: their mail names no
  site and no count. A story is in it where any site has the software, with the remark that
  it is in our inventory.
- **When.** On weekdays within `NEWS_MAIL_HOURS` in `.env` (default `7-18`: from 07:00 up to
  18:00 German time; decided 2026-11-26), at five past the hour, after the press was read and
  normalised. What comes up at night or on a weekend is in the first mail of the next working
  day; the board is asked four days back, enough for a long weekend.
- **Once.** What was announced is remembered (`news_announced`; stories by their articles too,
  since a story's name can change as it grows), whether or not anybody got a mail: switching the
  mail on brings what comes next, not the last days. An entry is announced again only if the
  sites take it up once more after two weeks.
- **If the relay fails,** nothing is marked and the job tries again (three times, then with
  the next hour); without a relay configured the announcements wait for it. A recipient the
  relay refuses does not stop the others.
- **What was sent:** **News setup → Mails sent** (`mail_log`, kind `news`), with what was
  announced and how sending went. The page also lists the sites the board reads with what each
  brought in thirty days (articles, read, with a CVE) and the last run's problem per site: a
  site that starts answering with a consent page shows as "read" without CVEs.
- **Preview.** **E-mail notifications → Preview** shows the caller their mail for today's
  announcements; on the host, as a shared mailbox would get it (`--admin`: with the sites'
  findings):

  ```sh
  cd /opt/radar && docker compose exec worker bgk-vuln-radar mail news --hours 72 --language de 2>/dev/null
  ```

- **The last line** says why the mail came and how to stop it. With `MAIL_CONTACT` in `.env`
  (an address, or a name with one) it names that contact: "Sie erhalten diese Mail, weil im
  Vulnerability-Radar (https://…) die Sicherheitsnachrichten für Sie abonniert wurden. Falls Sie
  diese abschalten möchten, wenden Sie sich bitte an: …". Without it, the second sentence says
  where the reader switches the mail off themselves. The address of the radar is the public URL.
- **Wording.** `news.subject.j2`, `news.txt.j2`, `news.html.j2` and the `news_…` entries of
  `words.en.j2` / `words.de.j2`, changed like the other mails' (step 16: copies in
  `mail-templates/`).
- Audit log: `mail.news` (a user's switch), `news.mailbox_add`, `news.mailbox_remove`.

Check after the update: **News setup** lists the nine sites; switch **Security news** on for
yourself and look at the preview. The first mail comes with the first new announcement within
the mail hours; `docker compose logs worker-egress | grep mail.news` shows each hour's outcome
(`quiet` outside the hours is not logged).

## 31. The CVEs without a Rapid7 check, over all sites

Built 2026-12-05. **No Rapid7 check** in the admins' menu lists every CVE that has open
findings in at least one site and that InsightVM has no check for: where only the radar warns
(step 14). Until now they showed per site (**Findings**, filter Rapid7 "no check yet") or per
CVE (**Lookup**).

- One row per CVE, the most urgent first: its highest priority over all sites, in KEV before
  the rest, then by CVSS and the newest. With it the CVSS score, the day it was published and
  how long ago that is, the software it was found on (three names, "and n more"), the sites
  with their open findings, and the installations of that software.
- A site's badge opens that site's **Findings** with the CVE and "no check yet" filtered: the
  same findings, the same number.
- **Priority** and **Confidence** narrow the list as on the Findings page; the rows then count
  the findings that are left.
- **Export CSV** downloads what the filters select, all pages, in the format of step 23: a row
  per CVE with its EPSS, all its software (50 names at most), the sites and a link to its
  lookup. It is the list for a coverage request to Rapid7. Each export is in the audit log
  (`rapid7.gaps_export`, with the filters and the number of CVEs).

A finding counts as on the Findings page: it is open (new, acknowledged, in progress), no
Rapid7 check names its CVE, InsightVM has not detected it at the site, and the site is not
archived. Two things to know before a row goes to Rapid7:

- **The check is per CVE, not per platform.** A check for a distribution's package counts for
  the same CVE in an application on Windows: that finding is not on the list. The list is
  the least of what InsightVM misses.
- **A row is not Rapid7's gap by itself.** A wrong match of the radar (a product taken for
  another) has no check either, and here it stands out: before asking Rapid7, open the site's
  findings and read "Why it matched".

Until Rapid7's vulnerability content has been loaded once (step 14) the page says so and lists
nothing. Admins only: `GET /api/rapid7/gaps` and `/api/rapid7/gaps/export.csv` answer 403 to
everyone else. No migration, no setting. Measured on 600,000 synthetic findings in six sites:
the list answers in about 0.1 s, an export of 9,300 CVEs takes under 2 s.

Check after the update: as admin, **No Rapid7 check** shows the list. Its line "n CVEs · m open
findings" counts what the tiles "no Rapid7 check" of all sites' Findings pages add up to; a
site's badge leads to as many findings as it says.

## 32. Matching in batches, and a watch on the worker

Built 2026-12-09, after the worker had run out of memory on every day since 2026-12-01
([REVIEW-2026-12-09-worker-oom.md](REVIEW-2026-12-09-worker-oom.md)). Nothing in this step
changes what the radar says: the same findings, the same news. What changed is how the worker
gets there, and that somebody is told when it does not.

- **A site is matched a batch of its software at a time.** The worker's memory no longer
  grows with the largest site: it holds one batch, about 20,000 affected-product rows and
  findings, whatever the site's size. Measured on a synthetic site with 525,000 findings
  (93 Chrome, 68 Edge and 26 Firefox entries among 3,187): before, 2.9 GiB at the peak and
  1.2 GiB kept afterwards; now 195 MiB at the peak (246 MiB for the whole worker process),
  in the same 33 seconds. Each batch is committed by itself. A matching that an update stops
  midway leaves the batches it wrote, and the next one does the rest; no finding is reported
  twice.
- **Each site has a job of its own.** Until now one job matched all sites in the order of
  their slugs, and the first site that failed kept the ones after it from their matching. Now
  a change of the data queues one job per site. A site whose matching fails is tried again
  after 1, 5 and 9 minutes, behind the sites that wait.
- **A job that kills its worker is given up.** A job whose worker died goes back to the queue
  as before: a site's matching twice, any other job five times. After that it is marked
  failed, and the log says `job.abandoned` at level error with the task and, for a matching,
  the site. The next change of the data queues a new matching of that site. Until 2026-12-09
  the same job came back every five minutes without end.
- **The worker says when a site is not matched.** Every quarter of an hour it logs
  `match.overdue` with the sites' slugs: a site with software whose last matching is more
  than six hours old although vulnerability data has come in since, or one that was never
  matched and has had software for six hours.
- **No container swaps.** Every service in `docker-compose.yml` has `memswap_limit` equal to
  its `mem_limit` (until now `worker` alone): a container that outgrows its limit is ended
  at once and does not make the host swap first. For `db` this means: should PostgreSQL
  ever need more than its 4 GiB, the kernel ends one of its processes and the database
  restarts its sessions, where before it would have swapped. Before the update,
  `docker stats --no-stream` shows how far each container is from its limit.
- **`match.finished` tells more.** Each site's line has `batches` and `peak_mib`: the most
  memory the worker process held while that site was matched, with what ran beside it.
  (This release also changes what the browsers' findings are: step 33.)
- **A health command, and a check for Checkmk**: below.

No migration, no setting. Jobs that wait in the queue at the update are done by the new
worker; a waiting matching of all sites queues the sites' jobs.

Check after the update:

```sh
cd /opt/radar
docker inspect -f '{{.Name}} {{.HostConfig.Memory}} {{.HostConfig.MemorySwap}}' $(docker compose ps -q)
docker compose exec worker bgk-vuln-radar health; echo "exit code $?"
docker compose exec worker bgk-vuln-radar match all
docker compose logs -f worker | grep -E '"event": "(match\.(finished|failed|overdue)|job\.(stalled|abandoned))"'
```

`docker inspect` prints the same number twice for every container. `health` prints a line for
the feeds and one for the matching, and exits with 0 when nothing is wrong. After
`match all`, one `match.finished` appears per site, in the order of the slugs, each with
its `batches` and `peak_mib`. The numbers of findings are those of the matching before, less
the older findings of browsers (step 33), which `resolved` counts.

**The worker's limit stays at 6 GiB for now.** It covers everything the worker does: the
matchings, the normalisations and the Rapid7 import, two jobs at a time. The measurements
above are from synthetic data; what the real sites need, `peak_mib` tells. After a week:

```sh
docker compose logs worker | grep '"event": "match.finished"' | grep -o '"peak_mib": [0-9]*' | sort -k2 -n | tail -n 3
docker stats --no-stream radar-worker
```

If the peaks stay far below it, the limit can go back to 2 GiB (`mem_limit` and
`memswap_limit` of `worker`, both): a lower limit catches a job that runs away sooner. Nothing
depends on it; the host has about 94 GiB.

### Monitoring with Checkmk

`bgk-vuln-radar health` answers what a monitoring system asks: one line per check as
`<state> <check> <text>` (0 ok, 1 warning, 2 critical), and the worst state as its exit code.

```text
1 feeds 1 of 16 unhealthy: nvd (failing)
2 matching overdue: fra-all (last 2026-12-09 01:09 UTC)
```

`scripts/checkmk-radar.sh` is a local check for the host's Checkmk agent. It passes these
two on and adds what only the host sees:

| Service | Says |
|---|---|
| `Radar_containers` | CRIT: a container is missing, not running or unhealthy. WARN: one has restarted three times or more since it was created (an update creates them anew, so the count starts at 0 then). Each container's restarts are a metric. |
| `Radar_oom_kills` | The processes the kernel ended for lack of memory in the last 24 hours, with their names: WARN from one, CRIT from three. It counts the whole host, the other stacks' processes too. |
| `Radar_feeds` | WARN: a feed is `failing` or `stale`, as the Sources page shows it. |
| `Radar_matching` | CRIT: a site's matching is overdue. After the stack was down for more than six hours it stays critical until the first matchings are through, some minutes. |

Install it once. It is not part of `install-update.sh`: copy it again when an update changes
the script.

```sh
sudo bash /opt/radar/scripts/checkmk-radar.sh        # what it reports now: four lines
sudo mkdir -p /usr/lib/check_mk_agent/local/300
sudo install -m 755 /opt/radar/scripts/checkmk-radar.sh /usr/lib/check_mk_agent/local/300/radar
```

The directory's name makes the agent run it every five minutes and keep the answer in
between. Then run the service discovery for dcvmcp01 in Checkmk and accept the four
services. The thresholds are variables at the top of the script (`RADAR_RESTARTS_WARN`,
`RADAR_OOM_CRIT`). With it, the first kill on 2026-12-01 would have shown as a warning the
same day.

## 33. Browsers: their CVEs count for 60 days

Built 2026-12-09, decided the same day: the radar is the early warning, not the record of
every vulnerability a machine has. For **Google Chrome, Microsoft Edge, Mozilla Firefox and
Firefox ESR** a CVE makes findings for 60 days after its publication, or after it was added
to KEV, as for Windows itself (step 13). Older ones are left to InsightVM, which checks the
installed version on every machine.

The reason is the numbers of 2026-12-09
([the review](REVIEW-2026-12-09-worker-oom.md), finding 7): on `fra-all`, 187 entries of
these three browsers made 406,000 of 451,000 findings. An outdated browser is affected by
every CVE since its build, each of its versions on the site is a software entry that gets
them all, and one update resolves thousands.

- **What stays.** Every CVE of the last 60 days, and every older one that was added to KEV
  in the last 60 days, on every browser entry it affects, with its priority as before. An
  outdated browser therefore always has findings: each release of its vendor brings new CVEs
  that affect it. **By software** still names the version to update to. In the mails the
  entries of a browser are one entry, each CVE once (step 34).
- **What goes.** A finding whose CVE leaves the window resolves with the reason "Browser
  CVEs count for 60 days; Rapid7 checks the installed version". That is no news: no mail,
  nothing on the radar's list.
- **Which software.** The entries identified as one of the four products, by the alias list
  or a site's mapping rule too. Not the software built on them (Edge WebView2 Runtime,
  Thunderbird), and not a Linux distribution's browser package, whose advisories name the
  fixed build.
- **The first matching after the update** resolves all older browser findings at once. By
  the review's count `fra-all` goes from about 451,000 open findings to about 211,000. The
  digest after it says so once ("Resolved meanwhile: …"), and the radar's tile **resolved**
  counts them for the period it shows. `match.finished` has `browsers_out_of_window`: the
  matches left out for their age, at every matching.

No migration, no setting. Other software is not touched: on `fra-all` everything that is not
one of the browsers made about 45,000 findings together. Should another product grow the
same way (many versions side by side, dozens of CVEs with every release), this counts the
candidates of a site. It prints product names of your inventory with numbers, nothing else:

```sh
cd /opt/radar
docker compose exec -T db sh -c 'PGPASSWORD="$(cat /run/secrets/db_owner_password)" psql -h 127.0.0.1 -U radar_owner -d radar' <<'EOF'
SELECT f.vendor, f.product, count(DISTINCT f.software_id) AS entries, count(*) AS open_findings,
       count(*) / count(DISTINCT f.software_id) AS per_entry
  FROM finding f JOIN site s ON s.id = f.site_id
 WHERE s.slug = 'fra-all' AND f.status <> 'resolved'
 GROUP BY 1, 2 ORDER BY open_findings DESC LIMIT 15;
EOF
```

A product for the window is one line in `BROWSERS` (`backend/src/bgk_vuln_radar/matching/browsers.py`).

Check after the update: after the first matching, the **Findings** of a site with browsers
show, for a Chrome entry, only CVEs published in the last 60 days or marked KEV;
filter Status *resolved* and the older ones carry the reason above.

## 34. Mails: a product's software entries are one entry

Built 2026-12-09. A browser stands in the inventory once per version and platform: Chrome on
91 software entries of `fra-all`, in 62 versions
([the review](REVIEW-2026-12-09-worker-oom.md), finding 8). A new CVE is found on each of them, and the
digest had a block of lines for each, the same CVEs 91 times over, with whatever else was new
in between. Now the digest and the P1 mail name such a product once:

```
- Google Chrome · 91 software entries, 62 versions
  4 vulnerabilities (1 P1, 3 P2) · update to 159.0.8154.58
  CVE-… · in CISA KEV · new
  CVE-… · CVSS 8.8 · new
  …
  https://vr.cdc.bgk-it.de/findings?site=fra-all&q=Google+Chrome&since=2026-12-09T06%3A00%3A00Z
```

- **What is put together.** The software entries of a site (or of a team, in a team's
  digest) with the same vendor and product name, as the inventory spells them, whose news the
  same update settles: the same version to update to, or none known for any of them, or "no
  fix yet" for all. Nothing is put together by a likeness of names.
- **What stays apart.** Entries of the product that need another update: the Chrome that
  already has that build and waits for the next, the branches of a product that each have
  their own fix, one package on two distributions with their own builds. An Ubuntu source
  package's entry (*mariadb … · 9 packages*) stays as it is.
- **What the entry says.** The product; the version or the platform only where all its
  entries share it (*Google Chrome 158.0.8127.109 · 2 software entries*: one version on two
  platforms). Each CVE once, by its most urgent finding: a CVE that is P1 on the one
  internet-facing entry is listed as P1. The number of vulnerabilities counts CVEs; the
  totals in the subject and at the top count findings, as before. The limit of 50 entries per
  priority counts what the mail lists, so more products fit.
- **The link** opens **Findings** with a search for the product's name and the news since
  the digest's start. The search takes a part of a name: the link of *Chrome* shows *Chrome
  Remote Desktop* too, and the product's entries that need another update. **By software**
  there shows them entry by entry.
- **The subject of a P1 mail** about one product names it with its CVE, or with the number
  of its CVEs ("P1 in fra-all: 2 vulnerabilities in Google Chrome"), not with the number of
  findings on its entries.
- **The radar's start page** is unchanged: a line per software entry, each with its teams,
  and each finding triaged on its own. The Teams cards (step 28) name a product once, as
  the mails do.

No migration, no setting. A copy of `words.en.j2` or `words.de.j2` in `mail-templates/` needs
the new line `software_entries` from the radar's file (step 16), or the product is named
without the number of its entries. A copy of `alert.subject.j2` keeps counting findings; take
the new file, or leave it.

Check after the update: **E-mail notifications** → **Preview** for a site with browsers, on a
day with news about them, names each browser once per version to update to, with the number
of its software entries. Or on the host:
`docker compose exec worker-egress bgk-vuln-radar mail digest fra-all`.

## Recovery

| Situation | What to do |
|---|---|
| Someone forgot the password or lost the phone | An admin: Users → the account → **Reset sign-in**. Password and authenticator are removed, the account's sessions end, and a new setup link replaces them. |
| No admin can sign in | `docker compose run --rm --no-deps api reset-sign-in --username radar-admin` prints a new setup link for that account; `create-admin` creates another admin. |
| `app_secret_key` lost or changed | No local account can sign in (their TOTP seeds cannot be decrypted). Reset every local account; start with `reset-sign-in` for an admin. |

## Upgrades

An upgrade replaces the software and keeps `.env`, `backup.env`, `secrets/`, `certs/`,
`mail-templates/` and the database, which lives in the Docker volume `radar_db-data`, outside `/opt/radar`. Never
run `docker compose down -v`: it deletes the volumes, and with them the database.

After migrating, `migrate` compares the database's tables and columns with the code's and
fails if one is missing, so a release never runs against a schema it does not fit. The same
check on demand: `docker compose exec worker bgk-vuln-radar check-schema`.

**What an update leaves behind.** The database and the staging volumes (`radar_db-data`,
`radar_rapid7-staging`, `radar_feed-staging`) are reused by every version; an update creates no
volume. It does leave build cache (`docker system df`) and the directories
`/opt/radar-old-<time>` and `/root/radar-backups/<time>`; the previous images, untagged once the
new build took their tags (about 450 MB per update, 330 MB more when the database's image changed), `install-update.sh` removes itself after a
successful start (since 2026-11-08; `docker image prune -f`, untagged images only). Once the new
version has run well for a few days:

```sh
docker builder prune -f --keep-storage 2GB   # old build cache; the next build takes a little longer
rm -rf /opt/radar-old-<time> /root/radar-backups/<time>
```

Never `docker system prune --volumes` or `docker volume prune` on this host: they can take the
database.

**Base images (2026-11-26).** `make audit` found fixes the pinned images lacked, and the
release of that day moves all of them:

- **Proxy: nginx 1.30.6 → 1.30.8.** nginx's security release of 2026-11-18 (1.30.7) closes six
  CVEs; three concern this configuration (TLS 1.3 on the listener: CVE-2026-118899; HTTP/2:
  CVE-2026-123007 and CVE-2026-123633), though only the NetScaler and the host reach the port.
  The image the proxy was built on, `nginxinc/nginx-unprivileged`, had no release with the
  fixes a week later, so the proxy is now built on the official `nginx` image and run without
  root by `frontend/Dockerfile` and `frontend/nginx.conf` (no `user` line, pid and temporary
  files under `/tmp`, container user 101; configuration and UI stay owned by root). Nothing
  changes in `.env`, the templates or the certificates. The r7ivm stack on this host uses
  the unprivileged image too and has the same six CVEs to look at.
- **Database: PostgreSQL 18.6 → 18.7** (2026-11-12, a security release). Its notes ask for a
  `REINDEX` of btree indexes on `bpchar` columns, GIN and `pg_trgm` GiST indexes, and for new
  full backups where incremental backups are used; the radar has only btree indexes on other
  types and backs up with `pg_dump`, so the update is the new image and the restart the
  update does anyway. The database starts on 18.7 with the data it has (minor versions share
  the format).
- **Backend: Python 3.14.9 → 3.14.10** and Debian's updates with it; `opentelemetry-api`
  1.45.2 (CVE-2026-126360, not reachable here: nothing traces). The UI's build stage moves to
  Node 24.22.3.

`install-update.sh` pulls the database image before the switch since then, so a registry that
refuses the pull stops the update while the old version runs (since 2026-12-23 it builds that
image in the same step, below).

Checked before the hand-over: `make check`, `make smoke`, `make security-check` (the same
result as before the change: no failure, the one known warning for the report-only CSP header,
TLS 1.2 and 1.3 only) and a rehearsal of the database step (a data directory made by 18.6,
started on 18.7 with the stack's settings: data, index scans and `amcheck` of the indexes
fine). `make audit` afterwards: nothing in the proxy image, nothing fixable in the backend
image or the dependencies, and **one fixable finding left in the PostgreSQL image as its
maintainers ship it**: libxml2 2.13.9-r2, CVE-2026-86144 (XInclude processing drops the
parser's flags, which matters where an application lets libxml2 load remote resources). The
radar sends no XML to the database, and nothing but the stack's own services reaches it. It
goes when the image is rebuilt or 18.8 arrives. Accepted by the radar's owner on 2026-11-26 as
not exploitable here, until 2027-02-28: `scripts/scan-images.sh` (`ACCEPTED`) holds the
reason and the day, lists the finding on every run and fails on it again after that day.

**Base images (2026-12-23).** A month later `make audit` found fixable findings of high
severity in all three images again, and the pins moved:

- **Database: PostgreSQL 18.7, the image's rebuild of 2026-12-16.** The same PostgreSQL with
  Alpine's updates: libxml2 2.13.9-r5, OpenSSL 3.5.10, krb5 1.22.4, and LLVM 22 and zstd 1.6.0
  in place of 21 and 1.5.7. The libxml2 finding accepted on 2026-11-26 is gone with it, and
  its entry is removed from `scripts/scan-images.sh`. The update recreates the `db` container
  on the data it has. Rehearsed: a data directory made by the old image, started on the new
  one (data, index scans, `amcheck` of btree and GIN indexes fine; ICU and musl are unchanged,
  so no collation changes its version).
- **Backend: Python 3.14.10 → 3.14.11** (2026-12-08, a maintenance release with security
  fixes in the standard library) and Debian's updates with it: OpenSSL 3.5.10
  (CVE-2026-107494, CVE-2026-124709), glibc 2.41-12+deb13u6 (CVE-2026-136270), shadow 4.17.5
  (CVE-2026-150246).
- **Proxy: nginx 1.30.8 → 1.30.9** (2026-12-09, six CVEs: CVE-2026-137663, CVE-2026-141128,
  CVE-2026-141132, CVE-2026-141133, CVE-2026-141135, CVE-2026-141138), and Alpine's updates
  with it (BusyBox 1.37.0-r35, OpenSSL 3.5.10).
- **Brotli (CVE-2026-111497, the decoder flaw in CISA KEV since 2026-10-27).** The images hold
  Brotli in one place: `brotli-libs` in the PostgreSQL image, there for libcurl. It has been
  the fixed 1.2.1 since the pin of 2026-11-08; the image pinned before that (PostgreSQL 18.6,
  the state of the last commit in git on 2026-12-23) has 1.2.0, which is affected. The backend
  and proxy images hold no Brotli, the lock files name no Brotli package, and the Node of the
  UI's build stage (24.22.3) bundles 1.2.1. On the host:
  `docker compose exec db apk info -v | grep brotli` prints `brotli-libs-1.2.1-r0`.

**The database image is built on the host (2026-12-23).** The official image's rebuild still
lacked fixes Alpine had, for the second time in two months: BusyBox 1.37.0-r31 with three CVEs
of high severity (CVE-2026-124747 in `wget`'s FTP resume, CVE-2026-140044, CVE-2026-38754;
fixed in r35). The `db` service is therefore built like the other two: `db/Dockerfile` takes
the official image, pinned there by tag and digest, and runs `apk upgrade` on it
(`bgk-vuln-radar-db`, 330 MB). PostgreSQL itself is compiled into the official image and
moves with the pin only; the step updates Alpine's packages around it, on 2026-12-23 BusyBox
(r35), krb5 (1.22.5) and apk-tools.

- **On the host** nothing changes in `.env`, the secrets or the volumes. The update builds
  the image in its build step and recreates the `db` container on the data it has. Rehearsed:
  a data directory written by the image the host runs today, started on the built one as
  user 70 with the stack's settings (the same content, index scans, `amcheck` of btree and GIN
  indexes fine, no collation with another version, nothing but `LOG` lines).
- **The build needs Alpine's package index** (`dl-cdn.alpinelinux.org`, "Firewall
  requirements"), as the
  proxy's build does already. Where it does not answer, the build stops and the old
  version keeps running.
- **Check after the update**, in `/opt/radar`:

  ```sh
  docker compose exec db apk info -v | grep -E 'brotli|^busybox-1'
  # brotli-libs-1.2.1-r0
  # busybox-1.37.0-r35
  docker compose exec proxy apk info -v | grep '^busybox-1'
  # busybox-1.37.0-r35
  ```

- **The way back** ("Rollback of an update") starts the previous version's compose file,
  which names the official image; Docker fetches it from Docker Hub again where the update's
  clean-up removed it. Both are PostgreSQL 18.7 and start on the same data.
- **The day of the updates.** Docker keeps the update step of each Dockerfile in its build
  cache for as long as the base image is the same, so a fix in a distribution's package used
  to arrive only with a new base image. The three Dockerfiles now name a day
  (`ARG OS_UPDATES=2026-12-23`); moving it forward runs the step again, on the development
  machine and on the host. `make audit` says when: a fixable finding in a distribution's
  package and no newer build of the base image.

`make audit` after that: nothing fixable in any of the three images, nothing in the locked
Python dependencies or the UI's production dependencies.

### Upgrades without git

On the dev machine, run `make smoke` first: it builds the archive, starts the stack from it
in a throwaway configuration and takes it down again, so a build or start that would fail on
the host fails there ([docs/development/releasing.md](docs/development/releasing.md)); `make security-check` runs the ZAP scans and
the browser check against that stack when the release changes the API, the UI's headers or
nginx. Then build the archive and copy it to the host
as in step 1. It holds only the software, never `.env`, secrets or certificates; its
`RELEASE` file names the version and the git commit. On dcvmcp01, as root, unpack it into a
new directory next to the installation and run its install script:

```sh
cd /tmp && sha256sum -c bgk-vuln-radar-<version>-<date>.tar.gz.sha256
mkdir /opt/radar-new && tar -C /opt/radar-new -xzf /tmp/bgk-vuln-radar-<version>-<date>.tar.gz
bash /opt/radar-new/scripts/install-update.sh
```

The script needs the running installation (`/opt/radar`; another one with `--target`) and
stops at the first problem:

1. **Checks.** `/opt/radar` is an installation, the archive holds no configuration, and
   every secret file the new version needs exists. A new optional secret (as
   `rapid7_api_key` was) is created empty; a new required one stops the script before it
   changes anything.
2. **Backup** to `/root/radar-backups/<time>/` (another directory with `--backup-dir`):
   `radar.dump` (pg_dump of the database) and `config.tgz` (`.env`, `backup.env`,
   `secrets/`, `certs/`, `mail-templates/`). Every run writes one.
3. **Configuration.** It copies those files into the new directory, with owners and modes,
   and lists settings of the new `.env.example` that `.env` does not set (their defaults
   apply; see step 2 of this guide).
4. **Build.** The new images (backend, proxy and, since 2026-12-23, the database) are built
   while the old version keeps running. If that fails, nothing has changed: the script removes the
   configuration it copied, and you run it again once the cause is fixed (usually no access to
   Docker Hub, `ghcr.io`, PyPI, npm or Alpine's package index; Docker Hub also limits anonymous pulls per address and
   hour, `toomanyrequests`, which passes by itself or with `docker login`).
5. **Switch and start.** `/opt/radar` becomes `/opt/radar-old-<time>`, with its
   `docker-compose.yml` renamed to `docker-compose.yml.disabled`, and the new directory
   takes its place. Migrations run first, then api and workers start. The script then watches
   the containers for 20 seconds: one that keeps failing (the workers have no health check of
   their own) stops it with an error and the way back. Installed systemd units that changed
   are copied to `/etc/systemd/system` (the egress firewall restarts with its new rules). The
   radar is down only for this restart; sign-ins stay valid.

The end of the output:

```
== 5/5 Start
radar-migrate  | schema up to date; privileges granted to radar_app
check: https://10.150.118.228:4444/api/session answers 401 (expected: 401)

Done. Backup: /root/radar-backups/20261023-115540. Old installation: /opt/radar-old-20261023-115540.
Both contain secrets: delete them once the new version has run fine for a while.
A shell that was in /opt/radar is now in /opt/radar-old-20261023-115540: cd /opt/radar again.
```

**Run `docker compose` only in `/opt/radar`.** A shell that was in `/opt/radar` during the
switch is in the old directory now, although its prompt still shows `/opt/radar`. There,
`docker compose up` would rebuild the backend image from the old source and restart api and
workers on it, without an error; the UI stays new and its pages fail with "Not Found". The
renamed compose file makes compose refuse instead ("no configuration file provided").

Records the previous version stored but could not use yet, such as the KEV catalog before
the vulnerability data arrived, are normalised by the worker within 15 minutes of the start;
nothing needs to be done.

The backup (an unencrypted dump) and the old directory both contain the secrets. Delete
them once the new version has run well for a few days:

```sh
rm -rf /opt/radar-old-<time> /root/radar-backups/<time>
```

### Rollback of an update

If the new version does not start or misbehaves, put the old directory back. The update
replaced the old images, so they are built again (mostly from the cache):

```sh
cd /opt/radar && docker compose down          # without -v: the database stays
mv docker-compose.yml docker-compose.yml.disabled
cd / && mv /opt/radar /opt/radar-failed-<time> && mv /opt/radar-old-<time> /opt/radar
cd /opt/radar && mv docker-compose.yml.disabled docker-compose.yml
docker compose build
```

If the new version brought migrations, the old version cannot run on the newer database
schema; this command lists the new migration files:

```sh
diff <(ls /opt/radar/backend/src/bgk_vuln_radar/migrations/versions) \
     <(ls /opt/radar-failed-<time>/backend/src/bgk_vuln_radar/migrations/versions)
```

If it lists any, restore the backup the update wrote; changes since the update are lost:

```sh
docker compose up -d --wait db
docker compose exec -T db sh -c 'PGPASSWORD="$(cat /run/secrets/db_owner_password)" PGOPTIONS="-c client_min_messages=warning" \
    psql -h 127.0.0.1 -U radar_owner -d radar -v ON_ERROR_STOP=1 \
    -c "DROP SCHEMA public CASCADE" -c "CREATE SCHEMA public" -c "REVOKE CREATE ON SCHEMA public FROM PUBLIC"'
docker compose exec -T db sh -c 'PGPASSWORD="$(cat /run/secrets/db_owner_password)" \
    pg_restore -h 127.0.0.1 --username=radar_owner --dbname=radar --no-owner --exit-on-error' \
    < /root/radar-backups/<time>/radar.dump
```

Then start the old version with `docker compose up -d --wait`; migrate grants radar_app its
privileges again. If the update replaced systemd units (its output says `updated
/etc/systemd/system/...`), copy the old ones back from `systemd/` and run `systemctl
daemon-reload`. Keep `/opt/radar-failed-<time>` until the cause is clear; it contains the
secrets too.

### Upgrades with git

On a host with access to the git server; take a backup first (step 10). Create secret
files that the new version needs yourself (compose names a missing one, see
[Troubleshooting](#troubleshooting)); from the Rapid7 import on, that is
`secrets/rapid7_api_key`, from the CVE data on `secrets/github_token`, and from the NVD key
on `secrets/nvd_api_key` (empty is fine for all three, step 3).

```sh
cd /opt/radar && git pull
docker compose build
docker compose up -d --wait     # migrate runs first, then api and workers restart
docker compose ps -a
```

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `radar-proxy` restarts, "cannot load certificate ... Permission denied" | The `certs` folder or files are not readable by UID 101 (step 4). |
| `docker compose up` fails with "Pool overlaps with other one on this address space" | A `RADAR_NET_*` subnet collides with another Docker network on the host; choose another in `.env` (step 2). |
| `migrate` exits 1, "schema lacks what the code needs: …" | The database misses a table or column the release expects, as `site_match.feeds` did until 2026-10-26 (a migration was changed after it had run). Do not start the release; send the lines to the developers. |
| `migrate` exits 1, "password authentication failed" | `db_owner_password` changed after the database volume was created. The database keeps the password of the first start; set the file back or change the password in PostgreSQL. |
| api restarts, "pass secrets as files" | A `RADAR_*PASSWORD`/`SECRET`/`KEY` variable is set in `.env`; remove it and use the file in `secrets/`. |
| Sign-in fails with "Cross-origin request refused" | The browser's address is not `RADAR_HOSTNAME`/`RADAR_PUBLIC_URL`; add it to `RADAR_EXTRA_ORIGINS` (and to the certificate). |
| Source `failing` on the Sources page | Admins see the last error there; usually DNS (`EGRESS_DNS` does not match the host's resolvers), the egress rules (step 7), or a perimeter firewall that does not let dcvmcp01 reach the feed's host ([Firewall requirements](#firewall-requirements)). |
| The NetScaler marks the service down | The monitor expects `401` from `GET /api/session`; check that `INGRESS_ALLOW` contains the SNIP (10.254.1.30), that it reaches 10.150.118.228:4444, and that the backend certificate is accepted (appendix). |
| `docker compose up` fails with "secret rapid7_api_key: ... no such file" (or `github_token`, `nvd_api_key`) | Create the (possibly empty) secret file, step 3. `install-update.sh` does this itself. |
| A Rapid7 run failed: "no Rapid7 API key configured" | `secrets/rapid7_api_key` is empty; step 11. Recreate worker-egress after filling it. |
| A Rapid7 run failed with 401 or 403 | The key is not an organisation key or a platform administrator's key, or it belongs to another region (`RAPID7_REGION`). |
| CVE List V5 `failing` with "answered 403" | GitHub's rate limit for the outbound address is used up (60 requests per hour without a token, shared with other machines). Add a token, step 12; the next run catches up. |
| *NVD* stays *running* for hours | Its first run reads NVD's whole list: about two and a half hours (step 12). `nvd.walk` in worker-egress's log shows how far it got. |
| *NVD* `failing` with "answered 403" | NVD refused the request: its rate limit (5 requests per 30 seconds without a key, per outbound address) or an invalid key. Check `secrets/nvd_api_key` (step 12) and recreate worker-egress; the next run resumes where the last one stopped. |
| *NVD* `failing` with "failed after 4 attempts" | NVD's API was overloaded or down, which happens. The run is retried after 1, 5 and 9 minutes, then with the schedule, and resumes from its progress; the other feeds do not wait for it. |
| worker-egress logs "No space left on device" during a CVE List V5 run | The first run, or one after a gap of more than three days, needs about 1.5 GB in the `radar_feed-staging` volume, which lives on the host's Docker disk. Free space there; the next run starts over. |
| A feed shows an old error although its host is reachable, and **Run now** answers that a run is already queued | A failed run waits for its retry. Before the update of 2026-10-26 the third retry waited 60 hours and held back Run now and the schedule all that time; since then retries come after 1, 5 and 9 minutes, the Sources page shows *retry at …*, and Run now starts a waiting retry at once. |
| After an update no `match.finished` appears, and the worker is idle | A matching of the release before 2026-10-26 failed and waits up to 60 hours for its retry; meanwhile no other matching can be queued. Releases from 2026-10-27 on move such a retry to now; before that, release it as in [Jobs waiting for a retry](#jobs-waiting-for-a-retry). |
| `Radar_oom_kills` warns, or `sudo journalctl -k` shows "Memory cgroup out of memory: Killed process … (bgk-vuln-radar)" and `radar-worker` restarts | A job needs more memory than the worker's `mem_limit`. Since 2026-12-09 a site's matching holds one batch at a time, and a job that kills its worker is given up the third time (`job.abandoned` in the worker's log names it); the other sites are matched meanwhile. [A worker that runs out of memory](#a-worker-that-runs-out-of-memory). |
| The worker logs `match.overdue`, or `Radar_matching` is critical | A site has gone six hours without a matching although vulnerability data came in. Its matching fails (`match.failed` in the worker's log, with the error), was given up (`job.abandoned`), or the worker does not run. Once the cause is gone, `docker compose exec worker bgk-vuln-radar match <slug>` queues it at once; the next change of the data does so too. |
| A feed stays at `never run` after **Run now** | Its first run has not finished: the first CVE List V5 run takes about 12 minutes, and the feed shows *running since …* meanwhile. A run whose worker was stopped is repeated within about 7 minutes (step 12). |
| Findings stay empty although the site has software | The matching runs after the distro feeds' first runs (Sources: the three OVAL feeds `ok`) and after an import; `docker compose logs worker \| grep match.finished` shows each run. Debian packages are not matched yet; other software needs a name the CVE records know, or a mapping rule (step 15). |
| An OVAL feed lists "no OVAL data known for Ubuntu 26.10" (or "no OVAL file for ...") | A machine runs a release the radar does not know, or one the distribution publishes no file for. Its packages get no findings; an update of the radar adds new releases. |
| *Rapid7 vulnerability content* `failing` with "no Rapid7 API key configured" | `secrets/rapid7_api_key` is empty: step 11. Recreate worker-egress after filling it. |
| *Rapid7 vulnerability content* lists the problem "Rapid7 counts … definitions and delivered …; not delivered: …" | Rapid7's API counts definitions it never returns, most of them modified on 2023-01-27 (a day of bulk edits; retired checks, presumably). No run can fetch them, so nothing needs to be done; the radar has all the others. If the number grows a lot, report the problem text. |
| *Metasploit modules* `failing` with "Metasploit modules that name a CVE shrank from … to …" | The downloaded list held far fewer modules than the last one: a damaged or truncated file. The stored modules stay; the next change of the file (usually within a day) brings a good one. If it persists, report the text. |
| *Rapid7 blog (emergent threats)* `failing` with "is not RSS" or "has no posts" | Rapid7 changed or broke its feed. The posts already stored stay; report the text. |
| The Rapid7 column says *not loaded yet* | The content feed's first run has not finished (about a quarter of an hour, step 14), or it fails: see the Sources page. |
| No finding is *detected* | Detections come with the Rapid7 import: the first one after the update (05:00, or Sync now). `rapid7.no_detections` in the worker's log means the export had no `asset_vulnerability` table. |
| *ENISA EUVD* `failing` with "answered 403" | ENISA limits the rate of requests. Within a walk the radar pauses for the next run by itself (`euvd.throttled` in worker-egress's log); `failing` means ENISA refused even a run's first page. Usually that passes within hours; if it lasts a day, ENISA blocks the host: ask your network admin which address ENISA sees, and ENISA. |
| A Windows finding resolved with "Windows CVEs count for 60 days" | By design (step 13): Windows CVEs make findings for 60 days after their publication or their addition to KEV. Rapid7 shows the machines that still lack the update. |
| A browser's finding resolved with "Browser CVEs count for 60 days" | By design (step 33): the CVEs of Chrome, Edge and Firefox make findings for 60 days after their publication or their addition to KEV. Rapid7 shows the machines that still run the old version. |
| A finding resolved with "Microsoft names no fixed build: its CVEs count for 60 days" | By design (step 13): as for Windows, for Microsoft software such as Microsoft 365 Apps whose records give no fixed build. |
| A finding resolved with "ignored by the site's mapping rule" | Someone ignored the software's name on the **Mapping review** page; **Rules** shows who. Deleting the rule brings the findings back with the next matching, which starts at once. |
| **Mapping review** is empty | The queue is made after each matching; after the update it fills with the first one (step 15). *Rapid7 finds, radar doesn't* also needs the Rapid7 detections (step 14). |
| Many new findings after the update of 2026-10-26 | Identity resolution (step 15) finds products by name that the plain names missed; they are baseline, not news. A wrong one: map or ignore its name on the **Mapping review** page, or report it. |
| About 3,100 *new* findings in the news (Sites → Mail preview) at 22:00 UTC on 2026-10-26, decided by NVD | NVD's first load, not news: the worker normalised its walk in part while it ran, and the rest came as news when it ended. Since the update of 2026-10-27 a first load is normalised only after its run has finished. |
| A site's last import is "held" | Its asset groups suddenly matched no or far fewer machines: a group was renamed or emptied in Rapid7. Check Sites → Rapid7; the site keeps its previous software meanwhile. |
| After an update the new pages fail with "Not Found" (404 from `/api/...`) | api and workers run the old backend image: `docker compose up` ran in the old directory, often in a shell that was in `/opt/radar` during the switch ([Upgrades without git](#upgrades-without-git)). In a fresh shell: `cd /opt/radar && docker compose build && docker compose up -d --wait --force-recreate`. |
| **Sites → Mail** shows "failed: MailNotConfigured: no SMTP relay is configured" | `SMTP_HOST` (and `MAIL_FROM`) are not set: step 16. Until they are, the digests are tried every weekday and P1 mails wait a day, then they are left to the digest. |
| A mail failed with `ConnectionRefusedError`, `TimeoutError` or `timed out` | worker-egress cannot reach the relay: `EGRESS_ALLOW` (step 7, restart the firewall service after a change), or the relay is down. Failed digests are tried again after 1, 5 and 9 minutes, then by the next weekday's. |
| A mail is *partly* sent, a recipient refused (`SMTPRecipientsRefused`) | The relay does not take mail for that address (another domain, a typo). Fix the user's address or the mailbox. |
| Someone switched the digest on and gets no mail | Their account has no e-mail address (the dialog says so), nothing was new (*nothing new* under Sites → Mail), or it is not 07:00 on a weekday yet. |
| Browser console shows CSP errors | A component injected inline styles or scripts. Report it with the console text; do not loosen the CSP. |

### Jobs waiting for a retry

Releases before 2026-10-26 waited up to 60 hours before retrying a failed feed run,
normalisation or matching, and the waiting job blocked new ones of its kind. To start all
such retries now (read-only first, then the change):

```sh
docker compose exec -T db sh -c 'PGPASSWORD="$(cat /run/secrets/db_owner_password)" psql -h 127.0.0.1 -U radar_owner -d radar' <<'SQL'
SELECT id, task_name, args, attempts, scheduled_at FROM procrastinate_jobs
 WHERE status = 'todo' AND scheduled_at > now() + interval '10 minutes';
UPDATE procrastinate_jobs SET scheduled_at = now()
 WHERE status = 'todo' AND scheduled_at > now() + interval '10 minutes'
RETURNING id, task_name;
SQL
docker compose logs -f worker | grep -E '"event": "(match|identity)\.|"level": "error"'
```

### A worker that runs out of memory

Until 2026-12-09 a matching held all findings of a site in memory at once. The site
`fra-all` with 455,000 findings needed 3.95 GiB; the worker was allowed 2 GiB, was killed 308
times in nine days and made the host swap each time
([the review](REVIEW-2026-12-09-worker-oom.md)). Since step 32 a site is matched in batches,
and the worker's need no longer follows the largest site. Its limit (`mem_limit: 6g` and
`memswap_limit: 6g` in `docker-compose.yml`) is there to stop a job that runs away. Keep the
two equal, for every service: without `memswap_limit` Docker lets a container use its limit
again as swap, and the host swaps for minutes before the kernel ends it.

Should a job outgrow the limit again, the signs are `Radar_oom_kills` in Checkmk (step 32),
`job.stalled` and then `job.abandoned` in the worker's log, and `match.overdue` if it is a
site's matching. To see it by hand, and which job it is:

```sh
cd /opt/radar
sudo journalctl -k --since today | grep 'Killed process'
docker inspect -f '{{.Name}} restarts={{.RestartCount}}' radar-worker
docker stats --no-stream radar-worker
docker compose logs --since 24h worker | grep -E '"event": "(job\.(stalled|abandoned)|match\.(failed|overdue))"'
docker compose logs --since 24h worker | grep '"event": "match.finished"'       # peak_mib per site
docker compose exec -T db sh -c 'PGPASSWORD="$(cat /run/secrets/db_owner_password)" psql -h 127.0.0.1 -U radar_owner -d radar' <<'EOF'
SELECT s.slug, m.matched_at, m.findings, m.took_ms
  FROM site s LEFT JOIN site_match m ON m.site_id = s.id ORDER BY m.matched_at NULLS FIRST;
EOF
```

`job.abandoned` names the task and its arguments; for a matching, `args` holds the site's id.
The query lists the sites that wait longest first. A job that was given up is not run again;
the next change of the data queues a new one, which gets three tries again. The jobs that ran
beside it in the same worker died with it and are queued again by themselves.

To raise the limit at once, without a restart, and to match the site again:

```sh
docker update --memory 8g --memory-swap 8g radar-worker
docker compose exec worker bgk-vuln-radar match <slug>
docker compose logs -f worker | grep -E '"event": "(match\.finished|job\.stalled)"'
```

`docker update` holds until the container is created again. Set the same values for
`worker` in `docker-compose.yml`, on the host and in the repository, or the next
`docker compose up` brings the old limit back. The host has about 94 GiB; the limit is
there to stop a runaway job, not because memory is short.

## Appendix: NetScaler configuration

An example for the NetScaler administrators. Users open <https://vr.cdc.bgk-it.de> (VIP on
port 443); the NetScaler connects from its SNIP 10.254.1.30 to dcvmcp01 on port 4444. Names
of the objects, the VIP and the certificate key pair are placeholders.

```
add serviceGroup sg_vr_4444 SSL -cip ENABLED X-Forwarded-For
bind serviceGroup sg_vr_4444 10.150.118.228 4444

add lb monitor mon_vr_api HTTP -httpRequest "GET /api/session" -respCode 401 -secure YES
bind serviceGroup sg_vr_4444 -monitorName mon_vr_api

add lb vserver vs_vr_443 SSL <VIP of vr.cdc.bgk-it.de> 443
bind lb vserver vs_vr_443 sg_vr_4444
bind ssl vserver vs_vr_443 -certkeyName <certkey for vr.cdc.bgk-it.de>
```

Points that matter for this application:

- **Certificate on the virtual server:** for `vr.cdc.bgk-it.de`, like the ones for
  `oi.cdc.bgk-it.de` and `r7mcp.cdc.bgk-it.de`. The dcvmcp01 certificate stays on the host.
- **Address:** `RADAR_PUBLIC_URL=https://vr.cdc.bgk-it.de`. The radar refuses sign-ins from
  origins it does not know, so a second name or another port has to be added to
  `RADAR_EXTRA_ORIGINS`.
- **Backend over HTTPS:** port 4444 accepts TLS only, with the dcvmcp01 certificate. If the
  NetScaler verifies backend certificates, send `dcvmcp01.bgk-it.de` as SNI and trust the
  issuing CA.
- **Health monitor:** `GET /api/session` answers `401` without a session while the API is
  up, and `502` from nginx when it is not. It needs no login and is not rate-limited.
- **Client addresses:** `-cip ENABLED X-Forwarded-For` adds the client address; nginx
  believes it only from `TLS_TRUSTED_PROXY=10.254.1.30` (the SNIP). Without that, the audit
  log shows the SNIP for every sign-in through the NetScaler, and all those users share one
  sign-in rate limit (10 attempts per minute and address).
- **Nothing else is needed:** no WebSocket, no sticky sessions (sessions live in the
  database), no rewrites. Uploads (phase 1) are at most 25 MB.
- **Firewall:** ufw does not apply to port 4444 (Docker publishes it); `INGRESS_ALLOW` in
  `.env` must contain the SNIP 10.254.1.30 (step 7).
- **Port 4444 and the SOC:** 4444 is also Metasploit's default listener port, and some
  IDS/NDR rules flag connections to it. Alerts for 10.254.1.30 → 10.150.118.228:4444 are
  this service; tell the SOC before go-live.
