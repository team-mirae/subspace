#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Runs on a midway host as root (through SSM). Installs or upgrades the
# subspace daemon and midway from the artifacts in S3. On first install it
# starts enrolling the daemon into the gate tranche in the background: the
# approval code goes to /var/log/midway-enroll.log (scripts/deploy-next.sh
# shows it), and midway serve starts once approved (midway-approved).
#
# install-midway.sh BUCKET VERSION CONTROL_HOST NAME [FINGERPRINT]
#
# FINGERPRINT is the coordinator's (master fingerprint, which
# scripts/deploy-next.sh asks the master host for): a first enrollment is
# made only with the coordinator that has it, so what this host pins for good
# is not whatever answered for CONTROL_HOST with a certificate the web PKI
# takes. Not needed for an upgrade.
set -eu
B=$1 V=$2 CONTROL=$3 NAME=$4 FP=${5:-}
case $FP in *[!0-9A-Fa-f-]*) echo "midway: the coordinator fingerprint has characters no fingerprint has" >&2; exit 1 ;; esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

aws s3 cp --only-show-errors "s3://$B/artifacts/$V/SHA256SUMS" SHA256SUMS
# SUMS_SHA256 comes with the command, from the machine that built the files
# (scripts/deploy-next.sh): the list in the bucket is believed only if it is
# that one.
echo "${SUMS_SHA256:?install-midway.sh is run by scripts/deploy-next.sh, which sets it}  SHA256SUMS" | sha256sum -c - >/dev/null ||
	{ echo "midway: SHA256SUMS in the bucket is not the one that was built; nothing was changed" >&2; exit 1; }
# midway.service is deploy/midway.service as it was built: the one unit there
# is.
for p in linux-arm64/subspace linux-arm64/midway midway.service; do
	f=$(basename "$p")
	aws s3 cp --only-show-errors "s3://$B/artifacts/$V/$p" "$f"
	want=$(awk -v f="$p" '$2 == f {print $1}' SHA256SUMS)
	got=$(sha256sum "$f" | cut -d' ' -f1)
	[ -n "$want" ] && [ "$want" = "$got" ] || { echo "$f: hash $got, want $want" >&2; exit 1; }
done
chmod 0755 subspace midway

# The state lives on the data volume: without it mounted, this would set up
# an empty directory on the root disk.
mountpoint -q /var/lib/midway ||
	{ echo "midway: /var/lib/midway is not a mount point (is the data volume attached and mounted?); nothing was changed" >&2; exit 1; }

# The gate socket is open to the midway group; it must exist before the
# daemon starts.
getent group midway >/dev/null || groupadd --system midway
id midway >/dev/null 2>&1 || useradd --system -g midway --home-dir /var/lib/midway --no-create-home --shell /sbin/nologin midway
rmdir /var/lib/midway/lost+found 2>/dev/null || true
chown midway:midway /var/lib/midway
chmod 0700 /var/lib/midway

for f in subspace midway; do
	[ -x /usr/local/bin/$f ] && cp -p /usr/local/bin/$f /usr/local/bin/$f.prev
done
./subspace install
install -m 0755 midway /usr/local/bin/midway

install -m 0644 midway.service /etc/systemd/system/midway.service
# midway needs nothing from AWS: it is kept from the instance metadata
# service, and with it from the instance role.
mkdir -p /etc/systemd/system/midway.service.d
printf '[Service]\nIPAddressDeny=169.254.169.254 fd00:ec2::254\n' > /etc/systemd/system/midway.service.d/no-imds.conf
systemctl daemon-reload

if subspace status 2>/dev/null | grep -q "tranche gate"; then
	systemctl restart midway
	echo "== midway upgraded (previous binaries kept as *.prev)"
	subspace status | head -3
	exit 0
fi
[ -n "$FP" ] || { echo "midway: no coordinator fingerprint to enroll with (scripts/deploy-next.sh passes it); not enrolling" >&2; exit 1; }
echo "== enrolling $NAME into the gate tranche with https://$CONTROL, fingerprint $FP (approve the code on the device page)"
cd /
# The log holds the enrollment code, which makes whoever enters it first the
# node's owner: it is root's alone (one left by an earlier run goes first, as
# it may be readable by everyone).
rm -f /var/log/midway-enroll.log
systemd-run --unit midway-enroll --collect \
	sh -c "umask 077; subspace up --server https://$CONTROL --fingerprint $FP --tranche gate --name $NAME > /var/log/midway-enroll.log 2>&1"
