# ceasd-grist

CEASD Grist deployment files. Docs are mostly about subject matter and administration; find them on Clickup.

## Sign-in with two-factor

Since December 2026, sign-in goes through AWS Cognito with a required authenticator app
(`compose.cognito.yaml`), instead of "Sign in with getgrist.com". Site owners add and remove
people by sharing in Grist as usual; `cognito-sync` creates and disables their logins to match.
See [cognito-sync/README.md](cognito-sync/README.md).
