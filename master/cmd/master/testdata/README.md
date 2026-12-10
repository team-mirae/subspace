# Test fixtures

## `store-before-hardware-keys/`

A master store written by the last version without the `hardware_keys` setting (commit
`2b5e305`), not by the code under test: a network with a superadmin `admin` (keys `admin-1`,
`admin-2`), an admin `ops` (`ops-1`) and a user `bob` (`bob-1`). Each key was registered and
used to sign in once through that version's sign-in service, so the credentials are stored as
that version stored them (no kind). `upgrade_test.go` opens a copy with the current code.

The keys are Ed25519 keys derived from their names (`fixtureKey` in `upgrade_test.go`), so the
test can sign in with them. They protect nothing.

To write it again, check out that commit, add `webauthntest.FromSeed` (as in the current
`core/webauthn/webauthntest/softkey.go`) and `storegen/main.go` to it, and run
`go run ./storegen DIR` there with an empty `DIR`.
