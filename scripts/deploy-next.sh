#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Deploys the new system to AWS from this machine: no console, no CloudShell,
# no SSH. Everything goes through the aws CLI (CloudFormation, S3, SSM).
#
#   scripts/deploy-next.sh check                 settings, AWS session, tools
#   scripts/deploy-next.sh build                 linux/arm64 + darwin/arm64 binaries in dist/next/<version>
#   scripts/deploy-next.sh base                  bucket + KEK stack (once)
#   scripts/deploy-next.sh host master|relay|midway  a new instance with its data volume
#   scripts/deploy-next.sh push                  upload the build to the bucket
#   scripts/deploy-next.sh install-master        install/upgrade master (new network on first run)
#   scripts/deploy-next.sh install-relay         install/upgrade the AWS relay; enroll it on first run
#   scripts/deploy-next.sh relay-approved        after approving the relay: register and start it
#   scripts/deploy-next.sh install-midway        install/upgrade midway; enroll it into gate on first run
#   scripts/deploy-next.sh midway-approved       after approving midway: hand it to its service account, start it
#   scripts/deploy-next.sh takeover master|relay|midway  move the role's Elastic IP to the new instance
#   scripts/deploy-next.sh status                stacks, instances, addresses
#   scripts/deploy-next.sh sh ROLE               a shell on the host (SSM session)
#   scripts/deploy-next.sh run ROLE CMD          run one command on the host as root
#
# Settings come from $DEPLOY_ENV (default local/deploy-next.env, never
# committed): see deploy/next/deploy-next.env.example.
#
# Elastic IPs: only `takeover` touches them, and only with associate-address.
# Nothing here releases an address, and no stack references one.
set -eu
cd "$(dirname "$0")/.."
ROOT=$(pwd)
ENVFILE=${DEPLOY_ENV:-local/deploy-next.env}
[ -f "$ENVFILE" ] || { echo "deploy-next: no settings file $ENVFILE (copy deploy/next/deploy-next.env.example)" >&2; exit 2; }
# shellcheck disable=SC1090
. "$ENVFILE"
: "${REGION:?}" "${VPC_ID:?}" "${SUBNET_ID:?}" "${IMAGE_ID:?}" "${CONTROL_HOST:?}" "${MESH_DOMAIN:?}" "${GATE_DOMAIN:?}"
: "${MESH_CIDR:?}" "${ADMIN:?}" "${RELAY_DOMAIN:?}" "${RELAY_NAME:?}" "${EIP_MASTER:?}" "${EIP_RELAY:?}"
BASE_STACK=${BASE_STACK:-subspace-base}
MASTER_STACK=${MASTER_STACK:-subspace-master}
RELAY_STACK=${RELAY_STACK:-subspace-relay}
MIDWAY_STACK=${MIDWAY_STACK:-subspace-midway}
MIDWAY_NAME=${MIDWAY_NAME:-midway}
MIDWAY_OWNER=${MIDWAY_OWNER:-svc-midway}
RELAY_CAP=${RELAY_CAP:-10GB}
# The hardware-key rule for superadmins and admins (docs/deploy-next.md).
HARDWARE_KEYS=${HARDWARE_KEYS:-enforce}
ATTESTATION_ROOTS=${ATTESTATION_ROOTS:-}
ALLOWED_AAGUIDS=${ALLOWED_AAGUIDS:-}
VERSION=${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
DIST=$ROOT/dist/next/$VERSION
export AWS_REGION=$REGION AWS_PAGER=""

say() { printf '== %s\n' "$*"; }
die() { echo "deploy-next: $*" >&2; exit 1; }

output() { # stack key
	aws cloudformation describe-stacks --stack-name "$1" --query "Stacks[0].Outputs[?OutputKey=='$2'].OutputValue" --output text
}
stack_of() { case $1 in master) echo "$MASTER_STACK" ;; relay) echo "$RELAY_STACK" ;; midway) echo "$MIDWAY_STACK" ;; *) die "role must be master, relay or midway" ;; esac; }
eip_of() { case $1 in master) echo "$EIP_MASTER" ;; relay) echo "$EIP_RELAY" ;; midway) echo "${EIP_MIDWAY:?EIP_MIDWAY is not set in $ENVFILE}" ;; esac; }
instance_of() { output "$(stack_of "$1")" InstanceId; }

# ssm ROLE SCRIPT...: run a shell script on the host as root, wait, print
# its output, and fail if it failed.
ssm() {
	role=$1; shift
	id=$(instance_of "$role")
	[ -n "$id" ] && [ "$id" != None ] || die "no $role instance (deploy-next.sh host $role)"
	params=$(python3 -c 'import json,sys; print(json.dumps({"commands": [sys.argv[1]], "executionTimeout": ["1800"]}))' "$*")
	cid=$(aws ssm send-command --instance-ids "$id" --document-name AWS-RunShellScript \
		--comment "deploy-next" --parameters "$params" --query Command.CommandId --output text)
	while :; do
		st=$(aws ssm get-command-invocation --command-id "$cid" --instance-id "$id" --query Status --output text 2>/dev/null || echo Pending)
		case $st in Pending | InProgress | Delayed) sleep 3 ;; *) break ;; esac
	done
	aws ssm get-command-invocation --command-id "$cid" --instance-id "$id" --query StandardOutputContent --output text
	err=$(aws ssm get-command-invocation --command-id "$cid" --instance-id "$id" --query StandardErrorContent --output text)
	[ -z "$err" ] || [ "$err" = None ] || printf '%s\n' "$err" >&2
	[ "$st" = Success ] || die "$role: command $st"
}

wait_ssm() { # role: until the instance answers SSM
	id=$(instance_of "$1")
	for _ in $(seq 60); do
		[ "$(aws ssm describe-instance-information --filters "Key=InstanceIds,Values=$id" --query 'InstanceInformationList[0].PingStatus' --output text 2>/dev/null)" = Online ] && return 0
		sleep 5
	done
	die "$1 ($id) never registered with SSM"
}

cmd=${1:-}
[ $# -gt 0 ] && shift
case $cmd in
check)
	aws sts get-caller-identity --query Arn --output text || die "no AWS session: run aws login"
	command -v go >/dev/null || die "no go"
	command -v python3 >/dev/null || die "no python3"
	aws ec2 describe-addresses --allocation-ids "$EIP_MASTER" "$EIP_RELAY" --query 'Addresses[].[AllocationId,PublicIp,InstanceId]' --output text
	echo "version $VERSION; settings $ENVFILE; ok"
	;;
build)
	rm -rf "$DIST"
	mkdir -p "$DIST"
	for t in linux/arm64 linux/amd64 darwin/arm64; do
		os=${t%/*} arch=${t#*/}
		mkdir -p "$DIST/$os-$arch"
		for c in master/cmd/master relay/cmd/relay client/cmd/subspace midway/cmd/midway; do
			[ "$os" = darwin ] && [ "$c" != client/cmd/subspace ] && continue
			CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w -X github.com/team-mirae/subspace/core.Version=$VERSION" \
				-o "$DIST/$os-$arch/$(basename "$c")" "./$c"
		done
	done
	cp deploy/next/install-master.sh deploy/next/install-relay.sh deploy/next/install-midway.sh "$DIST/"
	(cd "$DIST" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | sort | xargs shasum -a 256 > SHA256SUMS)
	say "built $DIST"
	cat "$DIST/SHA256SUMS"
	;;
base)
	aws cloudformation deploy --stack-name "$BASE_STACK" --template-file deploy/next/base.yaml --no-fail-on-empty-changeset
	say "bucket $(output "$BASE_STACK" BucketName)"
	;;
host)
	role=${1:?host master|relay|midway}
	type=t4g.small
	aws cloudformation deploy --stack-name "$(stack_of "$role")" --template-file deploy/next/host.yaml \
		--capabilities CAPABILITY_IAM --no-fail-on-empty-changeset \
		--parameter-overrides Role="$role" BaseStack="$BASE_STACK" VpcId="$VPC_ID" SubnetId="$SUBNET_ID" \
		ImageId="$IMAGE_ID" InstanceType="$type"
	say "$role: $(instance_of "$role") at $(output "$(stack_of "$role")" PublicIp) (temporary address)"
	wait_ssm "$role"
	say "$role answers SSM"
	;;
push)
	[ -f "$DIST/SHA256SUMS" ] || die "nothing built for $VERSION (deploy-next.sh build)"
	b=$(output "$BASE_STACK" BucketName)
	aws s3 sync --only-show-errors "$DIST" "s3://$b/artifacts/$VERSION/"
	say "pushed $VERSION to s3://$b/artifacts/$VERSION/"
	;;
install-master)
	b=$(output "$BASE_STACK" BucketName)
	kek=$(output "$BASE_STACK" KekArn)
	case $HARDWARE_KEYS in enforce | warn) ;; *) die "HARDWARE_KEYS must be enforce or warn" ;; esac
	case $ALLOWED_AAGUIDS in *[!0-9a-fA-F,-]*) die "ALLOWED_AAGUIDS: AAGUIDs (UUIDs) separated by commas, nothing else" ;; esac
	roots=
	if [ -n "$ATTESTATION_ROOTS" ]; then
		[ -f "$ATTESTATION_ROOTS" ] || die "ATTESTATION_ROOTS: no file $ATTESTATION_ROOTS"
		grep -q 'BEGIN CERTIFICATE' "$ATTESTATION_ROOTS" || die "ATTESTATION_ROOTS: $ATTESTATION_ROOTS holds no certificate"
		roots=attestation-roots.pem
		aws s3 cp --only-show-errors "$ATTESTATION_ROOTS" "s3://$b/artifacts/$VERSION/$roots"
	fi
	if [ -z "$ATTESTATION_ROOTS" ] || [ -z "$ALLOWED_AAGUIDS" ]; then
		say "ATTESTATION_ROOTS or ALLOWED_AAGUIDS is not set in $ENVFILE: the files on the master host stay as they are (/etc/master/attestation-roots.pem, /etc/master/allowed-aaguids); until both hold something, no key counts as a hardware key"
	fi
	ssm master "aws s3 cp --only-show-errors s3://$b/artifacts/$VERSION/install-master.sh /root/install-master.sh && sh /root/install-master.sh '$b' '$VERSION' '$kek' '$CONTROL_HOST' '$MESH_DOMAIN' '$GATE_DOMAIN' '$MESH_CIDR' '$ADMIN' '$HARDWARE_KEYS' '$ALLOWED_AAGUIDS' '$roots'"
	ssm master "master config set relay_domain '$RELAY_DOMAIN' 2>&1 || true"
	;;
install-relay)
	b=$(output "$BASE_STACK" BucketName)
	ssm relay "aws s3 cp --only-show-errors s3://$b/artifacts/$VERSION/install-relay.sh /root/install-relay.sh && sh /root/install-relay.sh '$b' '$VERSION' '$CONTROL_HOST' '$RELAY_NAME' '$RELAY_CAP'"
	for _ in $(seq 20); do
		out=$(ssm relay "cat /var/lib/relay/enroll.log 2>/dev/null" || true)
		echo "$out" | grep -qi 'code\|approve\|enrolled' && break
		sleep 3
	done
	printf '%s\n' "$out"
	say "approve that code on https://$CONTROL_HOST/device, then: deploy-next.sh relay-approved"
	;;
relay-approved)
	ssm relay "cat /var/lib/relay/enroll.log; systemctl enable --now relay && sleep 2 && relay status --state /var/lib/relay | head -15"
	ssm master "master relay set '$RELAY_NAME' --priority 0 --endpoint 'udp:$RELAY_NAME.$RELAY_DOMAIN:41900' --endpoint 'tls:$RELAY_NAME.$RELAY_DOMAIN:443' && master relay enable '$RELAY_NAME' && master relay list"
	;;
install-midway)
	b=$(output "$BASE_STACK" BucketName)
	# The admin enrolls it (approval with their key); then it is handed to a
	# service account, which never signs in.
	ssm master "master user tranches '$ADMIN' +gate >/dev/null; master user list | awk '\$1 == \"$MIDWAY_OWNER\"' | grep -q . || master user add '$MIDWAY_OWNER' -role service; master user tranches '$MIDWAY_OWNER' +gate"
	ssm midway "aws s3 cp --only-show-errors s3://$b/artifacts/$VERSION/install-midway.sh /root/install-midway.sh && sh /root/install-midway.sh '$b' '$VERSION' '$CONTROL_HOST' '$MIDWAY_NAME'"
	for _ in $(seq 20); do
		out=$(ssm midway "cat /var/log/midway-enroll.log 2>/dev/null" || true)
		echo "$out" | grep -qi 'code\|approve\|enrolled\|tranche gate' && break
		sleep 3
	done
	printf '%s\n' "$out"
	say "approve that code on https://$CONTROL_HOST/device, then: deploy-next.sh midway-approved"
	;;
midway-approved)
	ssm midway "subspace status | head -3"
	ssm master "master node transfer '$MIDWAY_NAME' '$MIDWAY_OWNER' 2>&1 || true; master node list"
	ssm midway "systemctl enable --now midway && sleep 3 && midway routes; systemctl is-active midway"
	;;
takeover)
	role=${1:?takeover master|relay|midway}
	id=$(instance_of "$role")
	alloc=$(eip_of "$role")
	ip=$(aws ec2 describe-addresses --allocation-ids "$alloc" --query 'Addresses[0].PublicIp' --output text)
	was=$(aws ec2 describe-addresses --allocation-ids "$alloc" --query 'Addresses[0].InstanceId' --output text)
	say "$role: $ip moves from $was to $id"
	aws ec2 associate-address --allocation-id "$alloc" --instance-id "$id" --allow-reassociation --query AssociationId --output text
	say "done; the old instance $was keeps running without it (stop it when you're happy)"
	;;
status)
	for s in "$BASE_STACK" "$MASTER_STACK" "$RELAY_STACK" "$MIDWAY_STACK"; do
		printf '%-18s %s\n' "$s" "$(aws cloudformation describe-stacks --stack-name "$s" --query 'Stacks[0].StackStatus' --output text 2>/dev/null || echo absent)"
	done
	aws ec2 describe-addresses --allocation-ids "$EIP_MASTER" "$EIP_RELAY" --query 'Addresses[].[AllocationId,PublicIp,InstanceId]' --output table
	;;
sh)
	role=${1:?sh master|relay|midway}
	exec aws ssm start-session --target "$(instance_of "$role")"
	;;
run)
	role=${1:?run master|relay|midway CMD}
	shift
	ssm "$role" "$*"
	;;
*)
	sed -n '4,24p' "$0" | sed 's/^# \{0,1\}//'
	exit 2
	;;
esac
