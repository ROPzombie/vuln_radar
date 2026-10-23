# Deploying bgk-vuln-radar

This guide installs the radar on **dcvmcp01** (10.150.118.228), next to the r7ivm (port
4446) and openwebUI (4447) stacks: an nginx container that terminates TLS and serves the
UI, the API, two background workers, a PostgreSQL database and a one-shot migration job.
Users reach it through the Citrix NetScaler at <https://vr.cdc.bgk-it.de>, or directly at
<https://dcvmcp01.bgk-it.de:4444>. Host name, address and port are variables in `.env`,
so another host works the same way.

State of the software: phase 0 of [docs/PLAN.md](docs/PLAN.md) and the first part of phase 1.
Sign-in with local accounts (OIDC can be added later), sites, teams and roles, audit log, the
feed framework with the CISA KEV connector, and the daily Rapid7 import that fills each
site's software work (step 11); the CVE sources and matching follow.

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
- Outbound access while building: Docker Hub, `ghcr.io`, PyPI (`pypi.org`,
  `files.pythonhosted.org`) and the npm registry (`registry.npmjs.org`), directly or through
  a proxy.
- Outbound HTTPS at runtime, directly (there is no corporate proxy), to the feed hosts in
  [README.md, "Egress allowlist"](README.md#egress-allowlist), and DNS through
  10.150.127.133 and 10.150.127.134. Phase 0 needs only `www.cisa.gov`.
- For backups: a GnuPG public key of the backup recipient, and a directory on a disk that
  is itself backed up.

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
it over through the jump host. `make-release.sh` prints these commands with the real file
name:

```sh
# on the dev machine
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

# Read by one container user (10010, the application):
chown 10010:10010 secrets/app_secret_key secrets/oidc_client_secret secrets/rapid7_api_key
chmod 400 secrets/app_secret_key secrets/oidc_client_secret secrets/rapid7_api_key
# Read by two container users (postgres 70 and the application 10010). The
# 0700 directory keeps them private on the host.
chmod 444 secrets/db_owner_password secrets/db_app_password
ls -ln secrets
# -r--r--r-- 1     0     0 48 ... db_app_password
# -r--r--r-- 1     0     0 48 ... db_owner_password
# -r-------- 1 10010 10010 64 ... app_secret_key
# -r-------- 1 10010 10010  0 ... oidc_client_secret
# -r-------- 1 10010 10010  0 ... rapid7_api_key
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

Only the NetScaler needs to reach port 4444 (and dcvmcp01 itself, which always can). Only `worker-egress` (feeds, later notifications) and `api` (a future IdP) need to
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
- internal hosts the radar needs later (SMTP relay, an on-prem IdP) are opened one by one
  with `EGRESS_ALLOW`.
- the `public` network may not open any connection.

In `.env`:

```sh
INGRESS_ALLOW="10.254.1.30"              # the NetScaler's SNIP only
EGRESS_DNS="10.150.127.133 10.150.127.134"
# EGRESS_ALLOW="10.150.1.25:25"          # internal ip:port, e.g. the SMTP relay (phase 1)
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
the egress allowlist for dcvmcp01. Check, from a machine outside `INGRESS_ALLOW` and from the
host:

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
**Sites → Members** as viewer, analyst or owner. Sites are kept apart: members see their
own sites only. Admins see every site and every team, so keep the admin group small.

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

## 11. Import the software from Rapid7

Every day at 05:00 (Berlin time) the radar downloads the software of all machines from the
Rapid7 Bulk Export, keeps each site's share and forgets the machines: no host name, IP
address or machine ID is stored. A new site stays empty until it has asset groups.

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
A site's first import is its baseline. If a site's groups suddenly match no machines, or
less than half of the last import's, the radar keeps the previous software and shows why
under Sites → Rapid7 and on the Software page; usually a group was renamed in Rapid7.

Check: `docker compose logs worker-egress | grep rapid7` shows `rapid7.fetch_started`, and
`docker compose logs worker | grep rapid7` shows `rapid7.import_done`. The **Software** page
lists each site's software.

## Recovery

| Situation | What to do |
|---|---|
| Someone forgot the password or lost the phone | An admin: Users → the account → **Reset sign-in**. Password and authenticator are removed, the account's sessions end, and a new setup link replaces them. |
| No admin can sign in | `docker compose run --rm --no-deps api reset-sign-in --username radar-admin` prints a new setup link for that account; `create-admin` creates another admin. |
| `app_secret_key` lost or changed | No local account can sign in (their TOTP seeds cannot be decrypted). Reset every local account; start with `reset-sign-in` for an admin. |

## Upgrades

An upgrade replaces the software and keeps `.env`, `backup.env`, `secrets/`, `certs/` and
the database, which lives in the Docker volume `radar_db-data`, outside `/opt/radar`. Never
run `docker compose down -v`: it deletes the volumes, and with them the database.

### Upgrades without git

On the dev machine, build the archive and copy it to the host as in step 1. It holds only
the software, never `.env`, secrets or certificates; its `RELEASE` file names the version
and the git commit. On dcvmcp01, as root, unpack it into a new directory next to the
installation and run its install script:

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
   `secrets/`, `certs/`). Every run writes one.
3. **Configuration.** It copies those files into the new directory, with owners and modes,
   and lists settings of the new `.env.example` that `.env` does not set (their defaults
   apply; see step 2 of this guide).
4. **Build.** The new images are built while the old version keeps running. If the build
   fails, nothing has changed: the script removes the configuration it copied, and you run
   it again once the cause is fixed (usually no access to Docker Hub, `ghcr.io`, PyPI or npm).
5. **Switch and start.** `/opt/radar` becomes `/opt/radar-old-<time>`, with its
   `docker-compose.yml` renamed to `docker-compose.yml.disabled`, and the new directory
   takes its place. Migrations run first, then api and workers start. Installed systemd units
   that changed are copied to `/etc/systemd/system` (the egress firewall restarts with its
   new rules). The radar is down only for this restart; sign-ins stay valid.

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
`secrets/rapid7_api_key` (empty is fine, step 3).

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
| `migrate` exits 1, "password authentication failed" | `db_owner_password` changed after the database volume was created. The database keeps the password of the first start; set the file back or change the password in PostgreSQL. |
| api restarts, "pass secrets as files" | A `RADAR_*PASSWORD`/`SECRET`/`KEY` variable is set in `.env`; remove it and use the file in `secrets/`. |
| Sign-in fails with "Cross-origin request refused" | The browser's address is not `RADAR_HOSTNAME`/`RADAR_PUBLIC_URL`; add it to `RADAR_EXTRA_ORIGINS` (and to the certificate). |
| Source `failing` on the Sources page | Admins see the last error there; usually DNS (`EGRESS_DNS` does not match the host's resolvers) or the egress rules (step 7). |
| The NetScaler marks the service down | The monitor expects `401` from `GET /api/session`; check that `INGRESS_ALLOW` contains the SNIP (10.254.1.30), that it reaches 10.150.118.228:4444, and that the backend certificate is accepted (appendix). |
| `docker compose up` fails with "secret rapid7_api_key: ... no such file" | Create the (possibly empty) secret file, step 3. |
| A Rapid7 run failed: "no Rapid7 API key configured" | `secrets/rapid7_api_key` is empty; step 11. Recreate worker-egress after filling it. |
| A Rapid7 run failed with 401 or 403 | The key is not an organisation key or a platform administrator's key, or it belongs to another region (`RAPID7_REGION`). |
| A site's last import is "held" | Its asset groups suddenly matched no or far fewer machines: a group was renamed or emptied in Rapid7. Check Sites → Rapid7; the site keeps its previous software meanwhile. |
| After an update the new pages fail with "Not Found" (404 from `/api/...`) | api and workers run the old backend image: `docker compose up` ran in the old directory, often in a shell that was in `/opt/radar` during the switch ([Upgrades without git](#upgrades-without-git)). In a fresh shell: `cd /opt/radar && docker compose build && docker compose up -d --wait --force-recreate`. |
| Browser console shows CSP errors | A component injected inline styles or scripts. Report it with the console text; do not loosen the CSP. |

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
