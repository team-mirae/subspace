#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Runs on a midway host as root (through SSM). Installs or upgrades the
# subspace daemon and midway from the artifacts in S3. On first install it
# starts enrolling the daemon into the gate tranche in the background: the
# approval code goes to /var/log/midway-enroll.log (scripts/deploy-next.sh
# shows it), and midway serve starts once approved (midway-approved).
#
# install-midway.sh BUCKET VERSION CONTROL_HOST NAME
set -eu
B=$1 V=$2 CONTROL=$3 NAME=$4
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

aws s3 cp --only-show-errors "s3://$B/artifacts/$V/SHA256SUMS" SHA256SUMS
for f in subspace midway; do
	aws s3 cp --only-show-errors "s3://$B/artifacts/$V/linux-arm64/$f" "$f"
	want=$(awk -v f="linux-arm64/$f" '$2 == f {print $1}' SHA256SUMS)
	got=$(sha256sum "$f" | cut -d' ' -f1)
	[ -n "$want" ] && [ "$want" = "$got" ] || { echo "$f: hash $got, want $want" >&2; exit 1; }
	chmod 0755 "$f"
done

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

cat > /etc/systemd/system/midway.service <<'EOF'
[Unit]
Description=midway (subspace inbound gate)
After=network-online.target subspace.service
Wants=network-online.target

[Service]
User=midway
Group=midway
ExecStart=/usr/local/bin/midway serve -data /var/lib/midway
Restart=always
RestartSec=2
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/midway
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload

if subspace status 2>/dev/null | grep -q "tranche gate"; then
	systemctl restart midway
	echo "== midway upgraded (previous binaries kept as *.prev)"
	subspace status | head -3
	exit 0
fi
echo "== enrolling $NAME into the gate tranche with https://$CONTROL (approve the code on the device page)"
cd /
systemd-run --unit midway-enroll --collect \
	sh -c "subspace up --server https://$CONTROL --tranche gate --name $NAME > /var/log/midway-enroll.log 2>&1"
