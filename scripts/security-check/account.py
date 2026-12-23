"""The scan account on the throwaway stack: an admin, signed in, with a site and some software by hand.

Run by scripts/security-check.sh in the backend's environment (httpx, pyotp):
    python account.py <stack directory> <auth.json to write> <https://127.0.0.1:PORT>

Creates the local admin "scan" (or gives it a new setup link), completes the setup, signs in, creates
the site "scan" with a team and three entries of software, and writes the session cookie and CSRF
token to auth.json for the scanners. Everything lives in the throwaway stack only.
"""

from __future__ import annotations

import json
import re
import secrets
import subprocess
import sys
import time

import httpx
import pyotp

stack, out_path, base = sys.argv[1:4]
COMPOSE = ["docker", "compose", "--project-name", "radar-smoke"]


def account(command: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [*COMPOSE, "run", "--rm", "-T", "api", command, "--username", "scan"], cwd=stack, capture_output=True, text=True
    )


run = account("create-admin")  # a fresh stack; an existing account gets a new link instead
if run.returncode != 0:
    run = account("reset-sign-in")
    run.check_returncode()
url = re.search(r"https?://\S+", run.stdout)
token = re.search(r"#([A-Za-z0-9_-]{20,})", url.group(0) if url else "")
if token is None:
    sys.exit("no setup link in the output of create-admin")
password = secrets.token_urlsafe(18)
# No Origin header: the allowed origin is the stack's RADAR_HOSTNAME, and scripts send none.
with httpx.Client(base_url=base, verify=False, timeout=30) as c:  # noqa: S501 - the stack's own test certificate
    info = c.post("/api/auth/setup/start", json={"token": token.group(1)}).raise_for_status().json()
    totp = pyotp.TOTP(info["totp_secret"])
    c.post("/api/auth/setup/complete", json={"token": token.group(1), "password": password, "totp": totp.now()}).raise_for_status()
    time.sleep(30 - time.time() % 30 + 1)  # the next TOTP step: the setup's code cannot be used again
    c.post("/api/auth/local/login", json={"username": "scan", "password": password, "totp": totp.now()}).raise_for_status()
    session = c.get("/api/session").raise_for_status().json()
    c.headers["X-CSRF-Token"] = session["csrf_token"]
    site = c.post("/api/sites", json={"slug": "scan", "name": "Scan"})
    if site.status_code not in (201, 409):
        site.raise_for_status()
    c.post("/api/sites/scan/teams", json={"slug": "network", "name": "Network", "description": ""})
    rows = [
        {"vendor": "Citrix", "product": "NetScaler ADC", "version": "14.1-29.72", "exposure": "internet-facing"},
        {"vendor": "Fortinet", "product": "FortiGate", "version": "7.4.4", "exposure": "dmz"},
        {"vendor": "Apache", "product": "Tomcat", "version": "9.0.80", "exposure": "internal"},
    ]
    c.post("/api/sites/scan/software", json={"entries": rows, "teams": ["network"]}).raise_for_status()
    cookie = "; ".join(f"{name}={value}" for name, value in c.cookies.items())
with open(out_path, "w", encoding="utf-8") as out:
    json.dump({"cookie": cookie, "csrf": session["csrf_token"]}, out)
print(f"signed in as {session['user']['username']} (admin: {session['user']['is_admin']}), site scan with 3 entries")
