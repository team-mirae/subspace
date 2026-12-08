#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Runs on the master host as root (scripts/deploy-next.sh sends it through
# SSM). Installs or upgrades the master from the artifacts in S3; on a host
# whose store is empty, initializes a new network and prints the first
# superadmin's registration link.
#
# install-master.sh BUCKET VERSION KEK_ARN CONTROL_HOST MESH_DOMAIN GATE_DOMAIN MESH_CIDR ADMIN
set -eu
B=$1 V=$2 KEK=$3 CONTROL=$4 MESH=$5 GATE=$6 CIDR=$7 ADMIN=$8
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

aws s3 cp --only-show-errors "s3://$B/artifacts/$V/linux-arm64/master" master
aws s3 cp --only-show-errors "s3://$B/artifacts/$V/SHA256SUMS" SHA256SUMS
want=$(awk '$2 == "linux-arm64/master" {print $1}' SHA256SUMS)
got=$(sha256sum master | cut -d' ' -f1)
[ -n "$want" ] && [ "$want" = "$got" ] || { echo "master: hash $got, want $want" >&2; exit 1; }
chmod 0755 master

upgrade=no
[ -f /var/lib/master/log ] && upgrade=yes
if [ $upgrade = yes ]; then
	systemctl start master-backup.service || echo "warning: backup before upgrade failed" >&2
	cp -p /usr/local/bin/master "/usr/local/bin/master.prev" 2>/dev/null || true
fi
rmdir /var/lib/master/lost+found 2>/dev/null || true
./master install

if [ ! -s /etc/master/kek ]; then
	aws secretsmanager get-secret-value --secret-id "$KEK" --query SecretString --output text |
		install -m 0400 -o master -g master /dev/stdin /etc/master/kek
fi
if [ ! -f /etc/master/.env ]; then
	printf 'MASTER_KEK_FILE=/etc/master/kek\n' > /etc/master/.env
	chmod 0640 /etc/master/.env
	chgrp master /etc/master/.env
fi
cat > /etc/master/backup-upload <<UP
#!/bin/sh
exec aws s3 cp "\$1" "s3://$B/backups/\$(basename "\$1")" --only-show-errors
UP
chmod 0755 /etc/master/backup-upload

# A new network on a new network's master: no compatibility with older
# clients, so their accommodations are off.
mkdir -p /etc/systemd/system/master.service.d
cat > /etc/systemd/system/master.service.d/next.conf <<'UNIT'
[Service]
ExecStart=
ExecStart=/usr/local/bin/master serve -data /var/lib/master -env /etc/master/.env -withhold-from-old-clients
UNIT
systemctl daemon-reload

if [ $upgrade = no ]; then
	echo "== new network: master init"
	master init -chown master -data /var/lib/master -env /etc/master/.env \
		-control-host "$CONTROL" -mesh-domain "$MESH" -gate-domain "$GATE" -mesh-cidr "$CIDR" -admin "$ADMIN"
	# Tranches: the usual layout, set up before the server starts (host
	# commands open the store themselves while no server runs). The
	# superadmin may enroll into all but gate.
	master tranche add core -level 0
	master tranche add cloud -level 1 -routable
	master tranche add edge -level 2 -exposed -routable
	master tranche add gate -level 3 -gate
	master user tranches "$ADMIN" +core +cloud +edge
	systemctl enable --now master master-backup.timer
	for _ in $(seq 30); do [ -S /var/lib/master/control.sock ] && break; sleep 1; done
else
	systemctl restart master
	for _ in $(seq 30); do master status >/dev/null 2>&1 && break; sleep 1; done
	echo "== upgraded (previous binary kept as /usr/local/bin/master.prev)"
fi
master status | head -20
