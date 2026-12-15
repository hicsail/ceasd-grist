#!/usr/bin/env python3
"""Keep Cognito logins in step with who has access to the Grist site.

Grist sign-in goes through an AWS Cognito user pool that only admins can add people to.
This service lets site owners keep managing access in Grist alone: every
SYNC_INTERVAL_SECONDS it

  * reads, read-only, the email of everyone with access to the Grist site
    (to the site itself, or to any of its workspaces or documents);
  * creates a Cognito login for anyone who has access but no login
    (Cognito emails them an invite with a temporary password);
  * re-enables the login of anyone who was removed and has been given access again;
  * disables the login of anyone who no longer has any access.

It never changes anything in Grist, and it needs no Grist password or API key.

Safety limits:
  * If Grist's user list can't be read, or comes back empty, nothing is changed.
  * If one pass would disable more than MAX_DISABLES_PER_RUN logins, it changes nothing
    at all (no logins created, enabled or disabled) and logs an error for a person to check:
    that many removals at once more likely means Grist was read wrongly.
  * At most MAX_CREATES_PER_RUN logins are created in one run; the rest wait for the next run.
  * Emails in KEEP_ENABLED (for example the Grist install admin) are never disabled.

Run with --once to do a single pass and exit (exit code 1 if the pass failed).
Set DRY_RUN=true to log what would change without changing anything.
"""

import datetime
import json
import os
import re
import signal
import sqlite3
import sys
import time

import boto3
from botocore.exceptions import BotoCoreError, ClientError

# Grist's built-in accounts, which are never real people.
SPECIAL_EMAILS = {
    "everyone@getgrist.com",
    "anon@getgrist.com",
    "support@getgrist.com",
    "thumbnail@getgrist.com",
    "preview@getgrist.com",
}
# Groups that grant access. Grist also keeps "guests" groups, which it fills in
# automatically from these, so they are left out.
ACCESS_GROUPS = ("owners", "editors", "viewers", "members")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
HEARTBEAT_SECONDS = 3600


def log(event, **fields):
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(json.dumps({"time": now, "event": event, **fields}), flush=True)


def env_list(name):
    return {v.strip().lower() for v in os.environ.get(name, "").split(",") if v.strip()}


def env_bool(name, default=False):
    v = os.environ.get(name)
    return default if v is None or v == "" else v.strip().lower() in ("1", "true", "yes", "on")


class Config:
    def __init__(self):
        missing = [n for n in ("COGNITO_POOL_ID", "GRIST_SITE") if not os.environ.get(n)]
        if missing:
            raise SystemExit(f"missing required setting(s): {', '.join(missing)}")
        self.pool = os.environ["COGNITO_POOL_ID"]
        self.region = os.environ.get("AWS_REGION") or "us-east-1"
        self.site = os.environ["GRIST_SITE"]
        self.db = os.environ.get("GRIST_DB", "/grist/home.sqlite3")
        self.interval = int(os.environ.get("SYNC_INTERVAL_SECONDS", "120"))
        self.max_creates = int(os.environ.get("MAX_CREATES_PER_RUN", "10"))
        self.max_disables = int(os.environ.get("MAX_DISABLES_PER_RUN", "3"))
        self.keep = env_list("KEEP_ENABLED")
        self.suppress_domains = env_list("SUPPRESS_INVITE_DOMAINS")
        self.dry_run = env_bool("DRY_RUN")


def grist_emails(db_path, site):
    """Emails of everyone with access to the site, its workspaces or its documents."""
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=30)
    try:
        row = con.execute("select id from orgs where domain = ?", (site,)).fetchone()
        if not row:
            raise RuntimeError(f"Grist site {site!r} not found")
        org_id = row[0]
        placeholders = ",".join("?" for _ in ACCESS_GROUPS)
        rows = con.execute(
            f"""
            select distinct lower(l.email)
              from group_users gu
              join logins l on l.user_id = gu.user_id
              join groups g on g.id = gu.group_id
              join acl_rules a on a.group_id = g.id
              left join workspaces w on w.id = a.workspace_id
              left join docs d on d.id = a.doc_id
              left join workspaces dw on dw.id = d.workspace_id
             where g.name in ({placeholders})
               and (a.org_id = ? or w.org_id = ? or dw.org_id = ?)
            """,
            (*ACCESS_GROUPS, org_id, org_id, org_id),
        ).fetchall()
    finally:
        con.close()
    return {e for (e,) in rows if e and e not in SPECIAL_EMAILS and EMAIL_RE.match(e)}



def cognito_users(client, pool):
    """Map of lowercased email -> {username, enabled, status} for every login in the pool."""
    users = {}
    for page in client.get_paginator("list_users").paginate(UserPoolId=pool):
        for u in page["Users"]:
            attrs = {a["Name"]: a["Value"] for a in u.get("Attributes", [])}
            email = (attrs.get("email") or u["Username"]).lower()
            users[email] = {"username": u["Username"], "enabled": u["Enabled"], "status": u["UserStatus"]}
    return users


def run_once(cfg, client, state):
    try:
        want = grist_emails(cfg.db, cfg.site)
    except Exception as e:  # any read problem: change nothing
        log("error", step="read_grist", error=str(e), action="changed nothing")
        return False
    if not want:
        log("error", step="read_grist", error="no one has access to the site", action="changed nothing")
        return False
    try:
        have = cognito_users(client, cfg.pool)
    except (BotoCoreError, ClientError) as e:
        log("error", step="read_cognito", error=str(e), action="changed nothing")
        return False

    to_create = sorted(want - have.keys())
    to_enable = sorted(e for e in want & have.keys() if not have[e]["enabled"])
    to_disable = sorted(e for e, u in have.items() if u["enabled"] and e not in want and e not in cfg.keep)

    if not (to_create or to_enable or to_disable):
        now = time.monotonic()
        if now - state.get("last_heartbeat", -HEARTBEAT_SECONDS) >= HEARTBEAT_SECONDS:
            log("in_sync", people_with_access=len(want), logins=len(have))
            state["last_heartbeat"] = now
        return True

    log("plan", create=to_create, enable=to_enable, disable=to_disable, dry_run=cfg.dry_run)
    ok = True
    if len(to_disable) > cfg.max_disables:
        # This many removals at once more likely means Grist was read wrongly than that an
        # owner removed that many people, so the whole pass is suspect: change nothing.
        log("error", step="disable", error=f"{len(to_disable)} logins would be disabled, "
            f"more than MAX_DISABLES_PER_RUN={cfg.max_disables}", action="changed nothing; please check",
            emails=to_disable)
        return False
    if len(to_create) > cfg.max_creates:
        log("warning", step="create", note=f"{len(to_create)} to create; doing {cfg.max_creates} now, the rest next run")
        to_create = to_create[: cfg.max_creates]
    if cfg.dry_run:
        return ok

    for email in to_create:
        suppress = email.rsplit("@", 1)[1] in cfg.suppress_domains
        args = dict(
            UserPoolId=cfg.pool,
            Username=email,
            UserAttributes=[{"Name": "email", "Value": email}, {"Name": "email_verified", "Value": "true"}],
            DesiredDeliveryMediums=["EMAIL"],
        )
        if suppress:
            args["MessageAction"] = "SUPPRESS"
        try:
            client.admin_create_user(**args)
            log("created", email=email, invite_emailed=not suppress)
        except (BotoCoreError, ClientError) as e:
            log("error", step="create", email=email, error=str(e))
            ok = False

    for email in to_enable:
        user = have[email]
        try:
            client.admin_enable_user(UserPoolId=cfg.pool, Username=user["username"])
            resent = False
            # Someone who never finished setting up gets a fresh invite: the old
            # temporary password has probably expired.
            if user["status"] == "FORCE_CHANGE_PASSWORD" and email.rsplit("@", 1)[1] not in cfg.suppress_domains:
                client.admin_create_user(UserPoolId=cfg.pool, Username=user["username"],
                                         MessageAction="RESEND", DesiredDeliveryMediums=["EMAIL"])
                resent = True
            log("enabled", email=email, invite_resent=resent)
        except (BotoCoreError, ClientError) as e:
            log("error", step="enable", email=email, error=str(e))
            ok = False

    for email in to_disable:
        user = have[email]
        try:
            client.admin_disable_user(UserPoolId=cfg.pool, Username=user["username"])
            client.admin_user_global_sign_out(UserPoolId=cfg.pool, Username=user["username"])
            log("disabled", email=email)
        except (BotoCoreError, ClientError) as e:
            log("error", step="disable", email=email, error=str(e))
            ok = False
    return ok


def main():
    cfg = Config()
    once = "--once" in sys.argv[1:]
    client = boto3.client("cognito-idp", region_name=cfg.region)
    stopping = {"now": False}

    def stop(*_):
        stopping["now"] = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    log("start", site=cfg.site, pool=cfg.pool, interval_seconds=cfg.interval, dry_run=cfg.dry_run,
        keep_enabled=sorted(cfg.keep), suppress_invite_domains=sorted(cfg.suppress_domains), once=once)
    state = {}
    while True:
        ok = run_once(cfg, client, state)
        if once:
            sys.exit(0 if ok else 1)
        deadline = time.monotonic() + cfg.interval
        while time.monotonic() < deadline and not stopping["now"]:
            time.sleep(1)
        if stopping["now"]:
            log("stop")
            return


if __name__ == "__main__":
    main()
