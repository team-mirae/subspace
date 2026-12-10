# Instructions for coding agents

`AGENTS.md` and `GEMINI.md` are symlinks to this file; edit only `CLAUDE.md`.

## Keep operator-specific and security-critical material in `./local/`

This repository is meant to be public. Anything that applies only to the operator's own
network, or that would help an attacker, goes in `./local/` (gitignored as a whole) and is
**never committed, pushed, or posted** (no commits, branches, PRs, issues, gists or comments),
not even on a temporary branch. That includes:

- security review findings (`local/findings-roundN.md`) and anything describing an unfixed
  vulnerability, exploit, or proof of concept;
- handoff notes, runbooks with real values, and scratch notes about the live deployment;
- real hostnames, IP addresses, AWS account/instance/resource IDs, bucket or secret names,
  registration links, fingerprints, and the like for the operator's hosts;
- scripts that only make sense against the operator's hosts.

Committed docs and code use placeholders (`CONTROL_HOST`, `REGION`, `i-...`) and
documentation address ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`)
instead of real values. Credentials and secrets never go anywhere in the repository, `./local/`
included.

Before committing, check `git status` and the diff for anything above. Never use
`git add -A` or `git add .` without reading what it stages, and never `git push --mirror`.

## Repository rules

- Go standard library only (`go.mod` has no `require` lines), `CGO_ENABLED=0`.
- `core/` is shared; `client/`, `master/`, `midway/` and `relay/` import only `core/`, never each other.
- Every `.go` file starts with `// SPDX-License-Identifier: BSD-2-Clause`.
- `./scripts/check.sh` enforces these; `scripts/test.sh quick` before every commit.

## Docs

`docs/deploy-next.md` (deploying on AWS with `scripts/deploy-next.sh`), `docs/plan.md` (what
is built and what is next), `docs/spec.md`, `docs/relay.md`, `docs/setup.md` (new network),
`docs/operations.md` (maintenance), `docs/deploy-aws.md` (AWS details), `docs/cost-aws.md`.
