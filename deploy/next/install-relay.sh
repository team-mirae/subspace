#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Runs on a relay host as root (through SSM). Installs or upgrades the relay
# from the artifacts in S3. On first install it starts enrollment in the
# background: the approval code goes to /var/lib/relay/enroll.log
# (scripts/deploy-next.sh shows it), and the relay starts once approved.
#
# install-relay.sh BUCKET VERSION CONTROL_HOST NAME DAILY_CAP
set -eu
B=$1 V=$2 CONTROL=$3 NAME=$4 CAP=$5
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

aws s3 cp --only-show-errors "s3://$B/artifacts/$V/linux-arm64/relay" relay
aws s3 cp --only-show-errors "s3://$B/artifacts/$V/SHA256SUMS" SHA256SUMS
want=$(awk '$2 == "linux-arm64/relay" {print $1}' SHA256SUMS)
got=$(sha256sum relay | cut -d' ' -f1)
[ -n "$want" ] && [ "$want" = "$got" ] || { echo "relay: hash $got, want $want" >&2; exit 1; }
chmod 0755 relay

id relay >/dev/null 2>&1 || useradd --system --home-dir /var/lib/relay --shell /sbin/nologin relay
rmdir /var/lib/relay/lost+found 2>/dev/null || true
chown relay:relay /var/lib/relay
chmod 0700 /var/lib/relay
[ -x /usr/local/bin/relay ] && cp -p /usr/local/bin/relay /usr/local/bin/relay.prev
./relay install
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
echo "== enrolling relay $NAME with https://$CONTROL (approve the code on the device page)"
# Started apart from this SSM command, which would otherwise wait for it.
cd /
systemd-run --unit relay-enroll --uid relay --gid relay --collect \
	sh -c "relay enroll --server https://$CONTROL --name $NAME --state /var/lib/relay > /var/lib/relay/enroll.log 2>&1"
