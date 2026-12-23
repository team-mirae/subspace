# Instructions for coding agents

`AGENTS.md` and `GEMINI.md` are symlinks to this file; edit only `CLAUDE.md`. The rules for every
contributor are in [`CONTRIBUTING.md`](CONTRIBUTING.md) and apply to you too.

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

## `main` is protected

Changes reach `main` only through a pull request (ruleset `protect-main`).

- Never push to `main`, force-push it or delete it, even if GitHub would let the push through.
  Work on a branch and open a pull request.
- History is linear: squash merge, no merge commits. One pull request becomes one commit, so
  keep it to one change.
- Commits have to be signed; unsigned ones on the branch can block even a squash merge. If yours
  are not signed, say so. Don't bypass the ruleset or change it to get a merge through.
- Merge only when the operator says so, and only once the required check, `basic`, has passed.

## Repository rules

- Go standard library only (`go.mod` has no `require` lines), `CGO_ENABLED=0`. The one exception is
  `core/xref`, a module of its own that only tests use.
- `core/` is shared; `client/`, `master/`, `midway/` and `relay/` import only `core/`, never each other.
- Every `.go` file starts with `// SPDX-License-Identifier: BSD-2-Clause`.
- `./scripts/check.sh` enforces these and more (TLS settings, `unsafe`, assembly, where public-key
  algorithms may be named; its header has the list). Don't add to its exceptions without a reason
  in the file.
- `scripts/test.sh quick` before every commit; `scripts/test.sh full` (needs Docker) before merging a
  change to the client, the gate or the deployment.

## CI

`.github/workflows/basic.yml` runs on every pull request, and on `main` unless only documents changed:
the contract, `scripts/check.sh`, vet and the unit tests of every package, all in the one job that
`main` requires (`scripts/scripttest` checks that none is dropped or may fail). The race detector,
fuzzing, the Docker suites and the browser are left to `scripts/test.sh full` and `ci.yml`, which
runs only by hand.

- **Contract.** `test/contract` holds the vectors of the latest release's contract, copied from the
  `subspace-compatible` repository. If it fails, the change breaks clients built from that contract:
  change the code, never the vectors. They are replaced only when a new contract is written.
- **Authentication.** A new route or daemon command must refuse a caller without a credential. The
  exceptions are listed in `publicRoutes` (`master/web/routeauth_test.go`) and `groupCommands`
  (`client/daemon/commandauth_test.go`); add to them only what is meant to be open. Routes go
  into a `routes.Table` (`master/routes`) and commands into `commands` (`client/daemon/commands.go`),
  each with who may call it, and nowhere else.
- Workflows hold no secrets, only read the repository, never use `pull_request_target`, and pin
  actions to a commit.

## Docs

- `docs/spec.md`: how the system works, and why. `docs/relay.md`: NAT traversal and relays.
- `docs/plan.md`: what is built and what is next.
- `docs/setup.md`: a new network, start to finish. `docs/deploy-next.md`: deploying on AWS with
  `scripts/deploy-next.sh`. `docs/operations.md`: maintenance. `docs/cost-aws.md`: prices.
- `docs/deploy-aws.md`: what is left of the old AWS stack (release signing keys, guards, alerts). Not
  for new deployments.
