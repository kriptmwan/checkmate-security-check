# Checkmate Security Check

A reusable, dependency-free security check for [Chainguard Checks](https://www.chainguard.dev/docs/chainguard/checks/getting-started), built solo for the WeMakeDevs **Checkmate** hackathon (Secure Your Project theme). It catches high-signal mistakes before merge, with no network access and no third-party packages.

## What it checks

| Rule | Catches |
| --- | --- |
| `secret/*` | Private keys, AWS access keys, GitHub/Slack tokens, hard-coded password/secret assignments |
| `secret/dotenv-committed` | Committed `.env` files (`.env.example` is fine) |
| `container/unpinned-base` | Dockerfile `FROM` with no tag or `:latest` (pin a tag, ideally a digest) |
| `container/runs-as-root` | Final image with no non-root `USER` |
| `ci/unpinned-action` | GitHub Actions not pinned to a full commit SHA |
| `ci/write-all-permissions` | Workflow `permissions: write-all` |
| `ci/pull-request-target` | The dangerous `pull_request_target` trigger |
| `supply-chain/curl-pipe-shell` | Downloading a script and piping it straight into a shell |

Findings are emitted as `::error file=...,line=...,title=...::` annotations plus a Markdown sandbox summary, so they surface natively in Chainguard Checks (and GitHub Actions). Exit code `0` = clean, `1` = findings.

## Reuse it in your repository

1. Install the Chainguard GitHub app on your repository and sign up for Chainguard Checks (free Starter plan, no card).
2. Copy `security_check.py` and `.chainguard/ci.yaml` into your repo.
3. Open a pull request — `presubmit / ci / security` and `presubmit / ci / unit-tests` run automatically; `security` also runs post-merge.

That is the whole integration: one Python file (standard library only, Python 3.9+) and one YAML file.

## Run it locally

```sh
python3 security_check.py .          # annotations + summary
python3 security_check.py . --format json
python3 -m unittest -v               # rule tests
```

## False positives

Add reviewed paths (glob patterns, one per line) to `.security-check-allowlist` in the scanned repo, with a comment explaining why. Never allowlist a real secret — revoke it and remove it from history instead.

## Limitations

This is a fast guardrail, not a full SAST/secret-scanning suite: it does not scan git history, binary files, or dependencies for CVEs. Pair it with Chainguard images/libraries and a dedicated scanner for defence in depth.

## Licence

MIT — see `LICENSE`. Built by Muhammad Wani (solo) for Checkmate, 28–31 Jan 2027.
