# Nginx Proxy Manager configuration

`config.json` declares the 22 active proxy hosts and three streams exported from
the live NPM database on 2026-12-01. The Compose file controls the container;
this manifest controls NPM objects through its API. The existing wildcard
certificate is referenced by domain name and remains managed by NPM. Its DNS
provider credentials and private key are deliberately absent from Git.

Run the comparison from a machine that can reach NPM:

```sh
NPM_EMAIL='your-npm-account@example.com' python3 nginx-proxy-manager/reconcile.py
```

The password is prompted without echo. To apply the displayed changes, repeat
with `--apply`. `NPM_API_TOKEN` can be supplied instead of email and password.
The command uses Python's standard library and verifies the declared state
after writing. It never deletes entries missing from the manifest; those are
reported as `unmanaged`. Renaming a domain therefore requires a deliberate
migration of the old entry.

Before applying a change, snapshot both
`HomeLab/Nginx-Proxy-Manager/data` and
`HomeLab/Nginx-Proxy-Manager/letsencrypt` in TrueNAS. Restore both datasets
together if rollback is needed. Do not edit `database.sqlite` directly.

The three streams remain in NPM's configuration, but the Compose file does not
publish their incoming ports. This manifest does not change port exposure.

Portainer polls the Git repository for Compose changes. It does not execute
`reconcile.py`. The GitHub Actions workflow validates pull requests and, when
enabled, applies changes to `main` through NPM's API. Set repository secrets
`NPM_EMAIL` and `NPM_PASSWORD`, then set repository variable
`NPM_RECONCILE_ENABLED=true` after the first authenticated dry run succeeds.
The workflow can also be run manually. Do not put NPM credentials in this public
repository.
