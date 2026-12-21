# SPDX-License-Identifier: BSD-2-Clause
#
# The build environment of a release: scripts/release-docker.sh runs the unchanged
# scripts/release.sh in it, so that a release is built with the same tools on any machine,
# whatever Go that machine has. It holds busybox and the Go toolchain from go.dev, and
# nothing else. Both are named by hash, so the image has the same contents wherever it is
# built:
#   - the base image by its digest (the multi-platform index of busybox:1.36.1-musl: one
#     static binary, no package manager);
#   - the Go archive by the SHA-256 that go.dev publishes for it
#     (https://go.dev/dl/?mode=json), which the builder checks before a build step sees
#     the file.
# No package is installed and nothing else is fetched. There is no "# syntax=" line either:
# it would fetch a Dockerfile frontend that is not pinned. The builder's own frontend has
# ADD --checksum from Docker 25 on.
#
# The Go version follows the go line of go.mod, the oldest toolchain a release is built
# with (docs/spec.md §8): to raise it, change the version in both URLs and both checksums
# below. scripts/scripttest refuses a version here that is older than go.mod's, and a base
# or an archive that is not pinned.
#
# What scripts/release.sh runs, from /usr/bin:/bin:/usr/sbin:/sbin and never from $PATH:
# /usr/bin/env, /bin/sh and /bin/echo by their paths, and dirname, basename, readlink,
# find, head, mktemp, chmod, rm, ls, id, sed, mkdir, sort, xargs, cmp, diff and cat, all of
# them busybox in /bin; shasum, which busybox does not have, is the wrapper below around
# its sha256sum (the same lines). tar is what scripts/release-docker.sh passes the tree in
# and the binaries out with. There is no git: release-docker.sh names the version.
FROM busybox:1.36.1-musl@sha256:3c6ae8008e2c2eedd141725c30b20d9c36b026eb796688f88205845ef17aa213 AS base

FROM base AS go-amd64
ADD --checksum=sha256:174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91 \
	https://go.dev/dl/go1.27.5.linux-amd64.tar.gz /go.tar.gz

FROM base AS go-arm64
ADD --checksum=sha256:6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb \
	https://go.dev/dl/go1.27.5.linux-arm64.tar.gz /go.tar.gz

# The archive for the machine the image is for (TARGETARCH: amd64 or arm64; the binaries
# it builds are the same either way). scripts/release.sh wants every file of the toolchain
# and every directory above it to belong to root, writable by nobody else, and checks that
# itself before each build; here it is made so and checked once.
FROM go-${TARGETARCH} AS toolchain
RUN mkdir -p /usr/local && tar -xzf /go.tar.gz -C /usr/local && \
	chown -R 0:0 /usr/local/go && chmod -R go-w /usr/local/go && \
	[ -z "$(find /usr/local/go \( ! -user 0 -o \( ! -type l \( -perm -020 -o -perm -002 \) \) \) -print | head -n 1)" ] && \
	/usr/local/go/bin/go version

FROM base
COPY --from=toolchain /usr/local/go /usr/local/go
COPY --chmod=755 <<'EOF' /usr/bin/shasum
#!/bin/sh
# shasum -a 256 FILE..., the one way scripts/release.sh calls it.
[ "${1-}" = -a ] && [ "${2-}" = 256 ] || { echo "shasum: only -a 256 in this image" >&2; exit 2; }
shift 2
exec /bin/sha256sum "$@"
EOF
# The build is not root, even here: like the account that builds a release on a Mac, it
# cannot change the toolchain or the tools it runs. It has no home directory to keep Go
# settings in, and works in /tmp.
USER 65534:65534
ENV HOME=/nonexistent
WORKDIR /tmp
