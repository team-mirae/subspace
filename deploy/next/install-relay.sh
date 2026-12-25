#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Runs on a relay host as root (through SSM). Installs or upgrades the relay
# from the artifacts in S3. On first install it starts enrollment in the
# background: the approval code goes to /var/lib/relay/enroll.log
# (scripts/deploy-next.sh shows it), and the relay starts once approved.
#
# install-relay.sh BUCKET VERSION CONTROL_HOST NAME DAILY_CAP [FINGERPRINT]
#
# FINGERPRINT is the coordinator's (master fingerprint, which
# scripts/deploy-next.sh asks the master host for): a first enrollment is
# made only with the coordinator that has it, so what this host pins for good
# is not whatever answered for CONTROL_HOST with a certificate the web PKI
# takes. Not needed for an upgrade.
set -eu
B=$1 V=$2 CONTROL=$3 NAME=$4 CAP=$5 FP=${6:-}
case $FP in *[!0-9A-Fa-f-]*) echo "relay: the coordinator fingerprint has characters no fingerprint has" >&2; exit 1 ;; esac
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

aws s3 cp --only-show-errors "s3://$B/artifacts/$V/linux-arm64/relay" relay
aws s3 cp --only-show-errors "s3://$B/artifacts/$V/SHA256SUMS" SHA256SUMS
# SUMS_SHA256 comes with the command, from the machine that built the files
# (scripts/deploy-next.sh): the list in the bucket is believed only if it is
# that one.
echo "${SUMS_SHA256:?install-relay.sh is run by scripts/deploy-next.sh, which sets it}  SHA256SUMS" | sha256sum -c - >/dev/null ||
	{ echo "relay: SHA256SUMS in the bucket is not the one that was built; nothing was changed" >&2; exit 1; }
want=$(awk '$2 == "linux-arm64/relay" {print $1}' SHA256SUMS)
got=$(sha256sum relay | cut -d' ' -f1)
[ -n "$want" ] && [ "$want" = "$got" ] || { echo "relay: hash $got, want $want" >&2; exit 1; }
chmod 0755 relay

# The state lives on the data volume: without it mounted, this would set up
# an empty directory on the root disk.
mountpoint -q /var/lib/relay ||
	{ echo "relay: /var/lib/relay is not a mount point (is the data volume attached and mounted?); nothing was changed" >&2; exit 1; }
id relay >/dev/null 2>&1 || useradd --system --home-dir /var/lib/relay --shell /sbin/nologin relay
rmdir /var/lib/relay/lost+found 2>/dev/null || true
chown relay:relay /var/lib/relay
chmod 0700 /var/lib/relay
# What is installed is kept as relay.prev, unless it is this very binary: then
# this is a second run, and relay.prev is what to go back to.
if [ -x /usr/local/bin/relay ] && [ "$(sha256sum </usr/local/bin/relay)" != "$(sha256sum <relay)" ]; then
	cp -p /usr/local/bin/relay /usr/local/bin/relay.prev
fi
./relay install
# The relay needs nothing from AWS: it is kept from the instance metadata
# service, and with it from the instance role.
mkdir -p /etc/systemd/system/relay.service.d
printf '[Service]\nIPAddressDeny=169.254.169.254 fd00:ec2::254\n' > /etc/systemd/system/relay.service.d/no-imds.conf
# Nor does any other user of this host reach it.
imds_guard
systemctl daemon-reload
if grep -q '^RELAY_DAILY_CAP=' /etc/relay/relay.env 2>/dev/null; then
	sed -i "s/^RELAY_DAILY_CAP=.*/RELAY_DAILY_CAP=$CAP/" /etc/relay/relay.env
else
	echo "RELAY_DAILY_CAP=$CAP" >> /etc/relay/relay.env
fi
# No older clients in the new network: their accommodations are off.
for kv in RELAY_REQUIRE_BIND_CHECK=true RELAY_REFUSE_ANY_RELAY_TICKETS=true; do
	k=${kv%%=*}
	grep -q "^$k=" /etc/relay/relay.env && sed -i "s/^$k=.*/$kv/" /etc/relay/relay.env || echo "$kv" >> /etc/relay/relay.env
done

if [ -n "$(ls -A /var/lib/relay 2>/dev/null | grep -v enroll.log)" ] && relay status --state /var/lib/relay >/dev/null 2>&1; then
	systemctl restart relay
	echo "== relay upgraded (previous binary kept as /usr/local/bin/relay.prev)"
	relay status --state /var/lib/relay | head -15
	exit 0
fi
[ -n "$FP" ] || { echo "relay: no coordinator fingerprint to enroll with (scripts/deploy-next.sh passes it); not enrolling" >&2; exit 1; }
echo "== enrolling relay $NAME with https://$CONTROL, fingerprint $FP (approve the code on the device page)"
# Started apart from this SSM command, which would otherwise wait for it.
cd /
systemd-run --unit relay-enroll --uid relay --gid relay --collect \
	sh -c "relay enroll --server https://$CONTROL --fingerprint $FP --name $NAME --state /var/lib/relay > /var/lib/relay/enroll.log 2>&1"
