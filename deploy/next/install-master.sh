#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Runs on the master host as root (scripts/deploy-next.sh sends it through
# SSM, with SUMS_SHA256 and NEW_NETWORK in its environment). Installs or
# upgrades the master from the artifacts in S3; with NEW_NETWORK=yes, on a
# host whose store is empty, it initializes a new network instead.
#
# install-master.sh BUCKET VERSION KEK_ARN CONTROL_HOST MESH_DOMAIN GATE_DOMAIN MESH_CIDR ADMIN \
#                   [HARDWARE_KEYS [ALLOWED_AAGUIDS [ROOTS_OBJECT ROOTS_SHA256]]]
#
# The last four are about the hardware-key rule for superadmins and admins
# (docs/operations.md, "Hardware keys"):
#   HARDWARE_KEYS    enforce (default) or warn: a new network's setting. On
#                    an upgrade it is not read: the network keeps its own
#                    (master config set hardware_keys).
#   ALLOWED_AAGUIDS  the approved authenticator models, comma-separated;
#                    written to /etc/master/allowed-aaguids. Empty: the file
#                    on the host is left as it is.
#   ROOTS_OBJECT     the key, under artifacts/VERSION/, of a PEM file with the
#                    vendors' attestation roots; installed as
#                    /etc/master/attestation-roots.pem. Empty: the file on
#                    the host is left as it is.
#   ROOTS_SHA256     the SHA-256 of that file, taken on the machine that
#                    uploaded it: a file in the bucket with another hash is
#                    refused. Required with ROOTS_OBJECT.
set -eu
B=$1 V=$2 KEK=$3 CONTROL=$4 MESH=$5 GATE=$6 CIDR=$7 ADMIN=$8
HARDWARE_KEYS=${9:-enforce} AAGUIDS=${10:-} ROOTS=${11:-} ROOTS_SHA256=${12:-}
case $HARDWARE_KEYS in enforce | warn) ;; *) echo "master: HARDWARE_KEYS must be enforce or warn, not '$HARDWARE_KEYS'" >&2; exit 1 ;; esac
if [ -n "$ROOTS" ]; then
	case $ROOTS_SHA256 in *[!0-9a-f]*) ROOTS_SHA256= ;; esac
	[ ${#ROOTS_SHA256} -eq 64 ] ||
		{ echo "master: no SHA-256 for $ROOTS (scripts/deploy-next.sh passes it); nothing was changed" >&2; exit 1; }
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

aws s3 cp --only-show-errors "s3://$B/artifacts/$V/linux-arm64/master" master
aws s3 cp --only-show-errors "s3://$B/artifacts/$V/SHA256SUMS" SHA256SUMS
# SUMS_SHA256 comes with the command, from the machine that built the files
# (scripts/deploy-next.sh): the list in the bucket is believed only if it is
# that one.
echo "${SUMS_SHA256:?install-master.sh is run by scripts/deploy-next.sh, which sets it}  SHA256SUMS" | sha256sum -c - >/dev/null ||
	{ echo "master: SHA256SUMS in the bucket is not the one that was built; nothing was changed" >&2; exit 1; }
want=$(awk '$2 == "linux-arm64/master" {print $1}' SHA256SUMS)
got=$(sha256sum master | cut -d' ' -f1)
[ -n "$want" ] && [ "$want" = "$got" ] || { echo "master: hash $got, want $want" >&2; exit 1; }
chmod 0755 master

# The store lives on the data volume. Without the volume, /var/lib/master is
# an empty directory on the root disk and looks like a host never set up.
mountpoint -q /var/lib/master ||
	{ echo "master: /var/lib/master is not a mount point (is the data volume attached and mounted?); nothing was changed" >&2; exit 1; }
upgrade=no
[ -f /var/lib/master/log ] && upgrade=yes
# A new network is made only when asked for by name (NEW_NETWORK=yes, from
# `deploy-next.sh install-master --new-network`), and never over a store.
case $upgrade:${NEW_NETWORK:-no} in
no:yes | yes:no) ;;
no:*)
	echo "master: no store in /var/lib/master; nothing was changed. If this host should have one, restore it (docs/operations.md). For a new network: scripts/deploy-next.sh install-master --new-network" >&2
	exit 1
	;;
*)
	echo "master: there is a store in /var/lib/master: not making a new network over it; nothing was changed" >&2
	exit 1
	;;
esac
if [ $upgrade = yes ]; then
	systemctl start master-backup.service || echo "warning: backup before upgrade failed" >&2
	cp -p /usr/local/bin/master "/usr/local/bin/master.prev" 2>/dev/null || true
fi
rmdir /var/lib/master/lost+found 2>/dev/null || true
./master install
# master serve needs nothing from AWS, so it is kept from the instance
# metadata service, and with it from the instance role. The backup unit
# uploads with that role and is left as it is.
mkdir -p /etc/systemd/system/master.service.d
printf '[Service]\nIPAddressDeny=169.254.169.254 fd00:ec2::254\n' > /etc/systemd/system/master.service.d/no-imds.conf

if [ ! -s /etc/master/kek ]; then
	aws secretsmanager get-secret-value --secret-id "$KEK" --query SecretString --output text |
		install -m 0400 -o master -g master /dev/stdin /etc/master/kek
fi
if [ ! -f /etc/master/.env ]; then
	printf 'MASTER_KEK_FILE=/etc/master/kek\n' > /etc/master/.env
	chmod 0640 /etc/master/.env
	chgrp master /etc/master/.env
fi
# What a hardware key is: master install created both files, without a
# certificate or a model, unless they were there. The deployment's settings
# replace them when they give any. The server does not start on a file it
# can't read, so the pair it will be given is checked before either is put
# in place: a mistake in the settings stops here, before a file is replaced
# or the server restarted.
roots_file=/etc/master/attestation-roots.pem
models_file=/etc/master/allowed-aaguids
if [ -n "$ROOTS" ]; then
	aws s3 cp --only-show-errors "s3://$B/artifacts/$V/$ROOTS" attestation-roots.pem
	echo "$ROOTS_SHA256  attestation-roots.pem" | sha256sum -c - >/dev/null ||
		{ echo "master: $ROOTS in the bucket is not the file deploy-next.sh uploaded" >&2; exit 1; }
	grep -q 'BEGIN CERTIFICATE' attestation-roots.pem || { echo "master: $ROOTS holds no certificate" >&2; exit 1; }
	roots_file=attestation-roots.pem
fi
if [ -n "$AAGUIDS" ]; then
	{
		echo "# Approved authenticator models (AAGUIDs), written by deploy-next.sh install-master"
		echo "# from ALLOWED_AAGUIDS in its settings; changes made here are overwritten."
		printf '%s\n' "$AAGUIDS" | tr ',' '\n'
	} > allowed-aaguids
	models_file=allowed-aaguids
fi
./master key-policy -attestation-roots "$roots_file" -allowed-aaguids-file "$models_file" || {
	echo "master: the attestation roots or the approved models can't be read (above); the server was not restarted and runs on with the files it had" >&2
	exit 1
}
[ -z "$ROOTS" ] || install -m 0640 -o root -g master attestation-roots.pem /etc/master/attestation-roots.pem
[ -z "$AAGUIDS" ] || install -m 0640 -o root -g master allowed-aaguids /etc/master/allowed-aaguids
cat > /etc/master/backup-upload <<UP
#!/bin/sh
exec aws s3 cp "\$1" "s3://$B/backups/\$(basename "\$1")" --only-show-errors
UP
chmod 0755 /etc/master/backup-upload

# A new network on a new network's master: no compatibility with older
# clients, so their accommodations are off. The two files say what a
# hardware key is, as in master.service itself (master install).
mkdir -p /etc/systemd/system/master.service.d
cat > /etc/systemd/system/master.service.d/next.conf <<'UNIT'
[Service]
ExecStart=
ExecStart=/usr/local/bin/master serve -data /var/lib/master -env /etc/master/.env -attestation-roots /etc/master/attestation-roots.pem -allowed-aaguids-file /etc/master/allowed-aaguids -withhold-from-old-clients
UNIT
systemctl daemon-reload

if [ $upgrade = no ]; then
	echo "== new network: master init"
	# The registration link is the first superadmin's credential, and what
	# this script prints is kept by Systems Manager. What the next commands
	# print goes to a file only root reads, and is shown with the link left
	# out. `scripts/deploy-next.sh link` issues a new link over a session
	# whose output is not kept; that also ends the one made here.
	show_init() { sed 's|[^ ]*/register/[^ ]*|(link withheld; get one with: scripts/deploy-next.sh link)|' "$work/init.out"; }
	exec 3>&1 >"$work/init.out"
	trap 'exec >&3 3>&-; show_init; rm -rf "$work"' EXIT
	master init -chown master -data /var/lib/master -env /etc/master/.env \
		-control-host "$CONTROL" -mesh-domain "$MESH" -gate-domain "$GATE" -mesh-cidr "$CIDR" -admin "$ADMIN" \
		-hardware-keys "$HARDWARE_KEYS"
	# Tranches: the usual layout, set up before the server starts (host
	# commands open the store themselves while no server runs). The
	# superadmin may enroll into all but gate.
	master tranche add core -level 0
	master tranche add cloud -level 1 -routable
	master tranche add edge -level 2 -exposed -routable
	master tranche add gate -level 3 -gate
	master user tranches "$ADMIN" +core +cloud +edge
	exec >&3 3>&-
	trap 'rm -rf "$work"' EXIT
	show_init
	systemctl enable --now master master-backup.timer
	for _ in $(seq 30); do [ -S /var/lib/master/control.sock ] && break; sleep 1; done
else
	systemctl restart master
	for _ in $(seq 30); do master status >/dev/null 2>&1 && break; sleep 1; done
	echo "== upgraded (previous binary kept as /usr/local/bin/master.prev)"
fi
# The first lines say, among other things, whether hardware keys are
# enforced and whether the server can recognise one.
master status | head -20
