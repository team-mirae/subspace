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

# imds_guard [USER...]: only root, and the users named, reach the instance
# metadata service, and with it the instance role's credentials. The units
# above are kept from it one by one; this covers everything else that does
# not run as root on this host (a session's shell user, a service that was
# broken into, anything installed later): an nftables table of its own that
# refuses their packets to the service's two addresses, loaded again at
# every boot by imds-guard.service. Root is not held by it, and what runs
# as root (the SSM agent, cloud-init, this script) goes on as before. A
# host without nft, where nftables can't be installed either, is left as it
# was, with a warning: the install does not fail for it.
imds_guard() {
	uids=0
	for u in "$@"; do uids="$uids, $(id -u "$u")"; done
	PATH=$PATH:/usr/sbin:/sbin
	command -v nft > /dev/null 2>&1 || dnf -y -q install nftables > /dev/null 2>&1 || :
	nft=$(command -v nft 2> /dev/null) || {
		echo "warning: no nft on this host, and nftables could not be installed: every local user still reaches the instance metadata service" >&2
		return 0
	}
	cat > /etc/imds-guard.nft << NFT
table inet imds_guard
delete table inet imds_guard
table inet imds_guard {
	chain output {
		type filter hook output priority filter; policy accept;
		ip daddr 169.254.169.254 meta skuid != { $uids } counter reject
		ip6 daddr fd00:ec2::254 meta skuid != { $uids } counter reject
	}
}
NFT
	cat > /etc/systemd/system/imds-guard.service << UNIT
[Unit]
Description=only root reaches the instance metadata service (/etc/imds-guard.nft)
DefaultDependencies=no
Wants=network-pre.target
Before=network-pre.target shutdown.target
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$nft -f /etc/imds-guard.nft

[Install]
WantedBy=sysinit.target
UNIT
	systemctl daemon-reload
	systemctl enable imds-guard.service > /dev/null 2>&1 ||
		echo "warning: imds-guard.service could not be enabled: the rule holds until the next boot only" >&2
	"$nft" -f /etc/imds-guard.nft ||
		echo "warning: the rule that keeps other users from the instance metadata service could not be loaded (above)" >&2
}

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

# What is installed is kept as *.prev, unless it is the very binary that comes
# now: then this is a second run, and *.prev is what to go back to.
for f in subspace midway; do
	if [ -x /usr/local/bin/$f ] && [ "$(sha256sum </usr/local/bin/$f)" != "$(sha256sum <$f)" ]; then
		cp -p /usr/local/bin/$f /usr/local/bin/$f.prev
	fi
done
./subspace install
install -m 0755 midway /usr/local/bin/midway

install -m 0644 midway.service /etc/systemd/system/midway.service
# midway needs nothing from AWS: it is kept from the instance metadata
# service, and with it from the instance role.
mkdir -p /etc/systemd/system/midway.service.d
printf '[Service]\nIPAddressDeny=169.254.169.254 fd00:ec2::254\n' > /etc/systemd/system/midway.service.d/no-imds.conf
# Nor does the subspace daemon (from its next start: it runs as root, which
# the rule below does not hold), nor any other user of this host.
mkdir -p /etc/systemd/system/subspace.service.d
printf '[Service]\nIPAddressDeny=169.254.169.254 fd00:ec2::254\n' > /etc/systemd/system/subspace.service.d/no-imds.conf
imds_guard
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
