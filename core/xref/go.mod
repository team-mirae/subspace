// CI-only reference module (docs/spec.md §0a, §1). Its own go.mod keeps it out
// of the root module, so shipped binaries stay dependency-free.
module github.com/team-mirae/subspace/core/xref

go 1.27

require (
	github.com/team-mirae/subspace v0.0.0
	golang.org/x/crypto v0.59.0
)

require golang.org/x/sys v0.50.0 // indirect

replace github.com/team-mirae/subspace => ../..
