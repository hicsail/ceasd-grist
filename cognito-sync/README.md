# cognito-sync

Grist sign-in goes through an AWS Cognito user pool that requires an authenticator app and
lets only admins create logins. This service means site owners never have to ask anyone
for a login: **they just share in Grist as usual.**

Every 2 minutes it reads who has access to the Grist site (the site itself, or any of its
workspaces or documents) and makes Cognito match:

| In Grist | What cognito-sync does |
| --- | --- |
| Someone is given access and has no login | Creates their login. Cognito emails them an invite with a temporary password. |
| Someone loses their last access | Disables their login and signs them out of Cognito. |
| A removed person is given access again | Re-enables their login (and re-sends the invite if they never finished setting up). |

It never changes anything in Grist. It reads Grist's home database read-only, runs as an
unprivileged user with a read-only filesystem, has no open port, and needs no Grist
password or API key. Its AWS access comes from the server's role and is limited to one
user pool (see "AWS permission" below).

## Safety limits

* If Grist's user list can't be read, or no one has access, it changes nothing.
* If one pass would disable more than `MAX_DISABLES_PER_RUN` logins (default 3), it changes
  nothing at all and logs an error: that many removals at once more likely means something
  is misconfigured. If an owner really did remove that many people, raise the limit for one
  run (see below).
* At most `MAX_CREATES_PER_RUN` logins (default 10) are created per pass; the rest follow
  2 minutes later. Cognito's built-in email sender allows about 50 emails a day.
* The Grist install admin (`GRIST_DEFAULT_EMAIL`) is never disabled.

## Things to know

* **Grist is the source of truth.** To block someone, remove their access in Grist. If you
  only disable them in Cognito, cognito-sync re-enables them while they still have access.
* Disabling a login stops new sign-ins right away. Someone already signed in keeps their Grist
  session, but it shows them nothing because their access is gone.
* Invites that expire (after 7 days) are not re-sent automatically. Re-send one with:
  `aws cognito-idp admin-create-user --user-pool-id <pool> --username <email> --message-action RESEND`
* If a Grist upgrade changes how Grist stores users, cognito-sync logs an error and changes
  nothing. Logins then need to be created by hand until it is updated.

## Running it

It is part of `compose.cognito.yaml`. Settings come from `.env`:

| Setting | Meaning |
| --- | --- |
| `OIDC_POOL` | Cognito user pool ID |
| `GRIST_SINGLE_ORG` | Grist site whose access is mirrored |
| `GRIST_DEFAULT_EMAIL` | never disabled |
| `SYNC_INTERVAL_SECONDS` | default 120 |
| `SYNC_DRY_RUN` | `true` to only log what would change |
| `SYNC_SUPPRESS_INVITE_DOMAINS` | comma-separated domains to create logins for without emailing (for test sites, e.g. `example.org`) |

Useful commands, from the deployment folder:

```sh
docker logs --tail 50 cognito-sync                               # what it has done (one JSON line per action)
docker compose run --rm --no-deps cognito-sync --once            # one pass now
docker compose run --rm --no-deps -e SYNC_DRY_RUN=true cognito-sync --once   # preview only
docker compose run --rm --no-deps -e MAX_DISABLES_PER_RUN=20 cognito-sync --once  # after a big, intended removal
```

## AWS permission

Add this inline policy (e.g. `cognito-sync`) to the server's instance role, with the pool ARN filled in:

```json
{"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
  "Action": ["cognito-idp:ListUsers", "cognito-idp:AdminCreateUser", "cognito-idp:AdminEnableUser",
             "cognito-idp:AdminDisableUser", "cognito-idp:AdminUserGlobalSignOut"],
  "Resource": "arn:aws:cognito-idp:us-east-1:<account>:userpool/<pool id>"}]}
```

The container gets the role's credentials from the instance metadata service, which needs
IMDS hop limit 2 (already the case for the CEASD servers).

## Tested

On the CEASD test copy (2026-12-15):
* created missing logins
* picked up a share (created the login) and a removal (disabled it), each within one 2-minute cycle
* re-enabled a re-added person
* made no change when the site name was wrong, the database was missing, or a pass would
  have disabled most logins.
