#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Deploys the new system to AWS from this machine: no console, no CloudShell,
# no SSH. Everything goes through the aws CLI (CloudFormation, S3, SSM).
#
#   scripts/deploy-next.sh check                 settings, AWS session, tools
#   scripts/deploy-next.sh build                 the release build (scripts/release.sh, in the build image) into dist/next/<version>
#   scripts/deploy-next.sh base                  bucket + KEK stack (once)
#   scripts/deploy-next.sh host master|relay|midway  a new instance with its data volume
#   scripts/deploy-next.sh alerts                a mail when somebody reads or changes the KEK, the backups or what guards them, and when the hosts send too much
#   scripts/deploy-next.sh guard                 policies for your own identity: nothing that undoes the rules without a fresh MFA sign-in
#   scripts/deploy-next.sh push                  upload the build to the bucket
#   scripts/deploy-next.sh install-master        upgrade master; --new-network: install it and make a new network
#   scripts/deploy-next.sh link [USER]           a registration link for USER (default ADMIN), in a session whose output is not kept
#   scripts/deploy-next.sh install-relay         install/upgrade the AWS relay; enroll it on first run
#   scripts/deploy-next.sh relay-approved        after approving the relay: register and start it
#   scripts/deploy-next.sh install-midway        install/upgrade midway; enroll it into gate on first run
#   scripts/deploy-next.sh midway-approved       after approving midway: hand it to its service account, start it
#   scripts/deploy-next.sh takeover master|relay|midway  move the role's Elastic IP to the new instance
#   scripts/deploy-next.sh status                stacks, instances, addresses
#   scripts/deploy-next.sh sh ROLE               a shell on the host (SSM session)
#   scripts/deploy-next.sh run ROLE CMD          run one command on the host as root (its output is kept by Systems Manager)
#
# Settings come from $DEPLOY_ENV (default local/deploy-next.env, never
# committed): see deploy/next/deploy-next.env.example.
#
# Elastic IPs: only `takeover` touches them, and only with associate-address.
# Nothing here releases an address, and no stack references one.
#
# What the hosts run is decided on this machine: the build, the hashes the hosts
# check, the commands they run as root. So this script works with the system's own
# tools (git, shasum, python3...), not with ones put first on $PATH; the AWS CLI
# and docker, which live elsewhere, are looked up there once and called by that
# path. See scripts/publish.sh, which does the same.
set -eu
# Nor with a shell function from the environment (scripts/publish.sh says why).
case "
$(/usr/bin/env)" in
*"
BASH_FUNC_"*)
	/bin/echo "deploy-next: the environment holds exported shell functions (BASH_FUNC_...); start scripts/deploy-next.sh from a shell without them" >&2
	exit 1
	;;
"
")
	/bin/echo "deploy-next: can't read the environment with /usr/bin/env" >&2
	exit 1
	;;
esac
user_path=$PATH
aws_bin=$(command -v aws 2>/dev/null) || aws_bin=""
docker_bin=$(command -v docker 2>/dev/null) || docker_bin=""
case $aws_bin in /*) ;; *) aws_bin="" ;; esac
case $docker_bin in /*) ;; *) docker_bin="" ;; esac
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
# The AWS CLI keeps your $PATH: it runs the session-manager-plugin it finds there.
aws() { PATH=$user_path "${aws_bin:?deploy-next: no aws CLI on \$PATH}" "$@"; }
aws_exec() { exec /usr/bin/env "PATH=$user_path" "${aws_bin:?deploy-next: no aws CLI on \$PATH}" "$@"; }
release_docker() {
	SUBSPACE_DOCKER=${docker_bin:?deploy-next: no docker on \$PATH (SUBSPACE_RELEASE_BUILD=native builds with the Go of this machine)} \
		scripts/release-docker.sh "$@"
}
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
ALERTS_STACK=${ALERTS_STACK:-subspace-alerts}
GUARD_STACK=${GUARD_STACK:-subspace-guard}
MIDWAY_NAME=${MIDWAY_NAME:-midway-1}
MIDWAY_OWNER=${MIDWAY_OWNER:-svc-midway}
RELAY_CAP=${RELAY_CAP:-10GB}
MASTER_TYPE=${MASTER_TYPE:-t4g.small}
RELAY_TYPE=${RELAY_TYPE:-t4g.small}
MIDWAY_TYPE=${MIDWAY_TYPE:-t4g.small}
# The hardware-key rule for superadmins and admins (docs/deploy-next.md).
HARDWARE_KEYS=${HARDWARE_KEYS:-enforce}
ATTESTATION_ROOTS=${ATTESTATION_ROOTS:-}
ALLOWED_AAGUIDS=${ALLOWED_AAGUIDS:-}
VERSION=${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
# Where the hosts' binaries are built: docker (the default: the build image,
# deploy/build/Dockerfile) or native (scripts/release.sh on this machine).
BUILD=${SUBSPACE_RELEASE_BUILD:-docker}
case $BUILD in docker | native) ;; *) echo "deploy-next: SUBSPACE_RELEASE_BUILD is docker or native, not '$BUILD'" >&2; exit 2 ;; esac
DIST=$ROOT/dist/next/$VERSION
export AWS_REGION=$REGION AWS_PAGER=""

say() { printf '== %s\n' "$*"; }
die() { echo "deploy-next: $*" >&2; exit 1; }
# VERSION names directories here and in the bucket and is part of commands
# that run as root on the hosts.
case $VERSION in '' | .* | *[!A-Za-z0-9._+-]*) die "VERSION '$VERSION': letters, digits, '.', '_', '+' and '-' only" ;; esac

case ${ALERT_TRAIL:-} in '' | full | data-only) ;; *) die "ALERT_TRAIL is full or data-only, not '$ALERT_TRAIL'" ;; esac
# (Always passed on: a parameter that isn't named keeps what the stack has.)
case ${ALERT_EGRESS_GB:=5} in
none) egress=0 ;;
0* | *[!0-9]*) die "ALERT_EGRESS_GB is a whole number of GB an hour, or none, not '$ALERT_EGRESS_GB'" ;;
*) egress=${ALERT_EGRESS_GB}000000000 ;;
esac
# The rules of the alert stacks are told by "<stack>-Alert": a longer name is cut
# short in theirs.
[ ${#ALERTS_STACK} -le 28 ] || die "ALERTS_STACK '$ALERTS_STACK': at most 28 characters"
case ${KEK_CHANGES_NEED_MFA:-} in '' | true | false) ;; *) die "KEK_CHANGES_NEED_MFA is true or false, not '$KEK_CHANGES_NEED_MFA'" ;; esac

# pin_install COMMAND: prints COMMAND, which fetches an install script from
# the bucket and runs it, with what the host needs to check it. The bucket
# only stores what was pushed; what a host runs is decided on this machine.
# The script's hash and the hash of SHA256SUMS, both taken from this
# machine's build, go to the host inside the command: the host checks the
# script before running it, the script checks SHA256SUMS, and every other
# file is checked against that. A command that names an install script in
# any other form is refused.
pin_install() {
	for n in install-master.sh install-relay.sh install-midway.sh; do
		fetch="aws s3 cp --only-show-errors s3://${b:-}/artifacts/$VERSION/$n /root/$n"
		case $1 in
		"$fetch && sh /root/$n "*)
			[ -f "$DIST/$n" ] && [ -f "$DIST/SHA256SUMS" ] ||
				die "no build of $VERSION in $DIST: the hashes the hosts check come from this machine's build (deploy-next.sh build, then push)"
			hs=$(shasum -a 256 "$DIST/$n" | cut -d' ' -f1)
			hsums=$(shasum -a 256 "$DIST/SHA256SUMS" | cut -d' ' -f1)
			[ ${#hs} -eq 64 ] && [ ${#hsums} -eq 64 ] || die "can't hash $DIST/$n and $DIST/SHA256SUMS"
			printf '%s' "$fetch && { echo '$hs  /root/$n' | sha256sum -c - >/dev/null || { echo '$n in the bucket is not the one built for $VERSION (deploy-next.sh push?); nothing was run' >&2; exit 1; }; } && SUMS_SHA256=$hsums NEW_NETWORK=${new_network:-no} sh /root/$n ${1#"$fetch && sh /root/$n "}"
			return 0
			;;
		esac
	done
	die "an install script runs on a host only as deploy-next.sh install-* starts it, with its hash"
}

output() { # stack key [region]
	aws cloudformation describe-stacks --stack-name "$1" --query "Stacks[0].Outputs[?OutputKey=='$2'].OutputValue" --output text ${3:+--region "$3"}
}
parameter() { # stack key
	aws cloudformation describe-stacks --stack-name "$1" --query "Stacks[0].Parameters[?ParameterKey=='$2'].ParameterValue" --output text
}
# there STACK [REGION]: is there such a stack? No answer is an error, not a no.
there() {
	why=$(aws cloudformation describe-stacks --stack-name "$1" --query "Stacks[0].StackStatus" --output text ${2:+--region "$2"} 2>&1) && return 0
	case $why in *"does not exist"*) return 1 ;; esac
	die "can't look up stack $1: $why"
}
# master_role prints the name of the master's instance role, or nothing while
# there is no master stack. Any other failure is one: a base stack told of no
# role would keep the master from its own KEK.
master_role() {
	if name=$(aws cloudformation describe-stack-resource --stack-name "$MASTER_STACK" --logical-resource-id InstanceRole \
		--query StackResourceDetail.PhysicalResourceId --output text 2>&1); then
		case $name in '' | None | *[!A-Za-z0-9+=,.@_-]*) die "stack $MASTER_STACK: '$name' is not a role name" ;; esac
		printf '%s' "$name"
		return 0
	fi
	case $name in *"does not exist"*) return 0 ;; esac
	die "can't look up the master's role in stack $MASTER_STACK: $name"
}
# deploy_base ROLE makes or updates the base stack. ROLE, the master's instance
# role, reads the KEK and the backups without MFA; empty: not known yet, and a
# role the stack already names stays. The other two are optional settings.
# KEK_CHANGES_NEED_MFA=true waits for the role: with it on, naming the role is
# itself a change that needs MFA, and a new network would need it halfway.
deploy_base() {
	strict=${KEK_CHANGES_NEED_MFA:-}
	if [ -z "$1" ] && [ "$strict" = true ]; then
		strict=
		say "KEK_CHANGES_NEED_MFA=true takes effect when \`host master\` names the master's role"
	fi
	set -- ${1:+"MasterRoleName=$1"} ${KEK_READER_ROLE_ARN:+"ReaderRoleArn=$KEK_READER_ROLE_ARN"} ${strict:+"KekChangesNeedMfa=$strict"}
	[ $# -eq 0 ] || set -- --parameter-overrides "$@"
	aws cloudformation deploy --stack-name "$BASE_STACK" --template-file deploy/next/base.yaml --no-fail-on-empty-changeset "$@"
}
stack_of() { case $1 in master) echo "$MASTER_STACK" ;; relay) echo "$RELAY_STACK" ;; midway) echo "$MIDWAY_STACK" ;; *) die "role must be master, relay or midway" ;; esac; }
type_of() { case $1 in master) echo "$MASTER_TYPE" ;; relay) echo "$RELAY_TYPE" ;; midway) echo "$MIDWAY_TYPE" ;; *) die "role must be master, relay or midway" ;; esac; }
eip_of() { case $1 in master) echo "$EIP_MASTER" ;; relay) echo "$EIP_RELAY" ;; midway) echo "${EIP_MIDWAY:?EIP_MIDWAY is not set in $ENVFILE}" ;; esac; }
instance_of() { output "$(stack_of "$1")" InstanceId; }

# ssm ROLE SCRIPT...: run a shell script on the host as root, wait, print
# its output, and fail if it failed.
ssm() {
	role=$1; shift
	script=$*
	case $script in */root/install-*) script=$(pin_install "$script") || exit 1 ;; esac
	id=$(instance_of "$role")
	[ -n "$id" ] && [ "$id" != None ] || die "no $role instance (deploy-next.sh host $role)"
	params=$(python3 -I -c 'import json,sys; print(json.dumps({"commands": [sys.argv[1]], "executionTimeout": ["1800"]}))' "$script")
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

# fingerprint prints the coordinator's fingerprint as the master host gives
# it: what a relay or a midway host enrolls with, so its first contact
# trusts this deployment's master and not the web PKI's word for the name.
fingerprint() {
	fp=$(ssm master "master fingerprint" | tr -d '[:space:]')
	case $fp in '' | *[!0-9A-F-]*) die "the master gave no coordinator fingerprint (master fingerprint): '$fp'" ;; esac
	printf '%s' "$fp"
}

loud() {
	echo "deploy-next: ########################################################################" >&2
	for l in "$@"; do echo "deploy-next: $l" >&2; done
	echo "deploy-next: ########################################################################" >&2
}
# alerts_state says whether the alerts reach anybody, and loudly when they don't.
alerts_state() {
	if [ "${ALERT_EMAIL:-}" = none ]; then
		echo "alerts: none from here (ALERT_EMAIL=none)"
		return 0
	fi
	if ! there "$ALERTS_STACK"; then
		loud "NO ALERTS: nobody is told when the KEK or a backup is read, or what guards them is" \
			"changed. Run deploy-next.sh alerts, or set ALERT_EMAIL=none in $ENVFILE" \
			"if you want none or have them from elsewhere (docs/deploy-next.md, \"Alerts\")."
		return 0
	fi
	logging=$(aws cloudtrail get-trail-status --name "$ALERTS_STACK-trail" --query IsLogging --output text 2>&1) || true
	case $logging in True | true) ;; *)
		loud "NO ALERTS: the trail they come from, $ALERTS_STACK-trail, records nothing ($logging)." \
			"To start it: aws cloudtrail start-logging --region $REGION --name $ALERTS_STACK-trail"
		;;
	esac
	topic_state "$ALERTS_STACK" "$REGION"
	if there "$ALERTS_STACK-iam" us-east-1; then
		topic_state "$ALERTS_STACK-iam" us-east-1
	else
		loud "NO ALERTS FROM IAM: there is no stack $ALERTS_STACK-iam in us-east-1. A new MFA device" \
			"or a changed role goes unreported. Run deploy-next.sh alerts."
	fi
}
# topic_state STACK REGION: who gets the mails of a stack's topic. SNS sends nothing to
# an address that has not confirmed, and says so nowhere else.
topic_state() {
	topic=$(output "$1" AlertTopicArn "$2")
	case $topic in arn:*) ;; *) loud "NO ALERTS from stack $1 ($2): it has no topic"; return 0 ;; esac
	subs=$(aws sns list-subscriptions-by-topic --region "$2" --topic-arn "$topic" --query "Subscriptions[].[SubscriptionArn,Endpoint]" --output text)
	mailed=no
	while read -r sub who; do
		case $sub in
		arn:*)
			mailed=yes
			echo "alerts: $1 ($2) mails $who"
			[ "$(aws sns get-subscription-attributes --region "$2" --subscription-arn "$sub" --query Attributes.ConfirmationWasAuthenticated --output text </dev/null)" = true ] ||
				echo "alerts:   confirmed by its link: whoever sees one of the mails can end them with the link in it (docs/deploy-next.md, \"Alerts\")"
			;;
		'' | None) ;;
		*)
			mailed=no-yet
			loud "NOT CONFIRMED: $who gets no alerts from $1 ($2) yet. SNS sent that" \
				"address a mail with a link to confirm. Don't open the link; copy it, and give the" \
				"Token in it to" \
				"  aws sns confirm-subscription --region $2 --topic-arn $topic \\" \
				"    --authenticate-on-unsubscribe true --token TOKEN"
			;;
		esac
	done <<EOF
$subs
EOF
	[ $mailed != no ] ||
		loud "NOBODY GETS THE ALERTS of $1 ($2): its topic has no subscription. A mail to confirm" \
			"that nobody answered expires after a few days. To have one sent:" \
			"  aws sns subscribe --region $2 --topic-arn $topic --protocol email --notification-endpoint ADDRESS"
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
	if [ "$BUILD" = docker ]; then
		release_docker --image || die "the build image is not ready (scripts/release-docker.sh header; SUBSPACE_RELEASE_BUILD=native builds with the Go of this machine)"
	else
		scripts/release.sh --check-env || die "the release build environment is not ready (scripts/release.sh header)"
	fi
	command -v python3 >/dev/null || die "no python3"
	aws ec2 describe-addresses --allocation-ids "$EIP_MASTER" "$EIP_RELAY" --query 'Addresses[].[AllocationId,PublicIp,InstanceId]' --output text
	alerts_state
	echo "version $VERSION; settings $ENVFILE; ok"
	;;
build)
	# What the hosts run is what is committed, built as a release is: by
	# scripts/release.sh in the build image (scripts/release-docker.sh: the
	# commit alone, a toolchain pinned by hash), or, with
	# SUBSPACE_RELEASE_BUILD=native, by scripts/release.sh with this machine's
	# toolchain, its empty cache and none of this account's Go settings (see
	# its header). The two give the same bytes.
	dirty=no
	case $VERSION in *-dirty) dirty=yes ;; esac
	# A native build takes what is on disk, whatever VERSION says it is.
	[ "$BUILD" = docker ] || [ -z "$(git status --porcelain -- core client master midway relay deploy scripts go.mod go.sum)" ] || dirty=yes
	[ $dirty = no ] || [ "${ALLOW_DIRTY:-}" = 1 ] || die "uncommitted changes ($VERSION): commit them, or set ALLOW_DIRTY=1 to build what is on disk"
	# The image is given the commit, never what is on disk.
	case $BUILD:$VERSION in docker:*-dirty) die "what is on disk and not committed ($VERSION) is built natively only: SUBSPACE_RELEASE_BUILD=native ALLOW_DIRTY=1" ;; esac
	# One commit, read once: HEAD can move while the build runs.
	commit=$(git rev-parse --verify --quiet "HEAD^{commit}") || die "this repository has no commit"
	tagged=$(git rev-parse --verify --quiet "refs/tags/$VERSION^{commit}" || true)
	[ -z "$tagged" ] || [ "$tagged" = "$commit" ] ||
		echo "deploy-next: WARNING: building commit $commit as $VERSION, and the tag $VERSION is another commit ($tagged)" >&2
	# What becomes root on the hosts is on origin/main, where others can read it; a
	# release (vX.Y.Z) has its signed tag too (scripts/release-commit.sh). What is on disk
	# is no commit at all, and ALLOW_DIRTY=1 has asked for just that.
	release=$(printf '%s\n' "$VERSION" | grep -Ex 'v[0-9]+\.[0-9]+\.[0-9]+' || true)
	if [ $dirty = yes ]; then
		echo "deploy-next: WARNING: building what is on disk, which is in no public history (ALLOW_DIRTY=1)" >&2
	else
		scripts/release-commit.sh "$commit" ${release:+"$release"} || die "$VERSION is not built: its commit is not part of the public history (above)"
	fi
	rm -rf "$DIST"
	mkdir -p "$DIST"
	if [ "$BUILD" = docker ]; then
		release_docker -r "$commit" -o "dist/next/$VERSION/.build" "$VERSION" >/dev/null
	else
		SUBSPACE_RELEASE_DIST="dist/next/$VERSION/.build" scripts/release.sh "$VERSION" >/dev/null
	fi
	for t in linux/arm64 linux/amd64 darwin/arm64; do
		mv "$DIST/.build/${t%/*}_${t#*/}" "$DIST/${t%/*}-${t#*/}"
	done
	rm -rf "$DIST/.build"
	# What root runs on the hosts comes from where the binaries came from: the
	# commit, or, built natively, what is on disk.
	for f in deploy/next/install-master.sh deploy/next/install-relay.sh deploy/next/install-midway.sh deploy/midway.service; do
		if [ "$BUILD" = docker ]; then
			git --no-replace-objects cat-file blob "$commit:$f" > "$DIST/$(basename "$f")"
		else
			cp "$f" "$DIST/"
		fi
	done
	(cd "$DIST" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | sort | xargs shasum -a 256 > SHA256SUMS)
	say "built $DIST"
	cat "$DIST/SHA256SUMS"
	;;
base)
	role_name=$(master_role) || exit 1
	deploy_base "$role_name"
	say "bucket $(output "$BASE_STACK" BucketName)"
	[ -n "$role_name" ] || say "there is no stack $MASTER_STACK yet: \`host master\` makes it and names its role here"
	role_name=$(parameter "$BASE_STACK" MasterRoleName)
	case $role_name in '' | None) role_name="no role yet" ;; esac
	say "the KEK and the backups are read by: $role_name; a session with MFA${KEK_READER_ROLE_ARN:+; $KEK_READER_ROLE_ARN}"
	;;
alerts)
	# Two stacks: the trail and the rules here, and IAM's rules in us-east-1, the
	# one region its events arrive in.
	email=${ALERT_EMAIL:-}
	[ "$email" != none ] || die "ALERT_EMAIL=none says that no alerts are wanted from here (stacks that are there stay until you delete them)"
	exists=no
	if there "$ALERTS_STACK"; then
		exists=yes
		[ -n "$email" ] || email=$(parameter "$ALERTS_STACK" AlertEmail)
	fi
	if [ -z "$email" ] || [ "$email" = None ]; then
		[ -t 0 ] || die "who gets the alerts? Set ALERT_EMAIL in $ENVFILE (or to none, if you want none)"
		printf 'Mail address that gets the alerts: ' >&2
		read -r email
	fi
	case $email in *[!A-Za-z0-9.@_+-]* | *@*@* | @* | *@) die "ALERT_EMAIL: '$email' is not a mail address" ;; *@*.*) ;; *) die "ALERT_EMAIL: '$email' is not a mail address" ;; esac
	# The account's first trail with management events is free and a second one
	# isn't, so an account that has one is asked which way it wants it.
	trail=${ALERT_TRAIL:-}
	if [ -n "$trail" ] || [ $exists = no ]; then
		others=$(aws cloudtrail describe-trails --query "trailList[?IsMultiRegionTrail && Name!='$ALERTS_STACK-trail'].Name" --output text)
		[ "$others" != None ] || others=
		case $trail:$others in
		data-only:) die "ALERT_TRAIL=data-only, but the account has no other trail for all regions: nothing would report reads of the KEK or changes of IAM. Leave it out, or set it to full" ;;
		:?*) die "the account has a trail for all regions already ($(echo $others)). Set ALERT_TRAIL=data-only if it records all management events, reads included: this one then adds only the reads and writes of the backups. Or ALERT_TRAIL=full for a second trail that records them again, which AWS charges for (docs/cost-aws.md)" ;;
		esac
	fi
	case $trail in full) management=true ;; data-only) management=false ;; *) management= ;; esac
	kek=$(output "$BASE_STACK" KekArn)
	b=$(output "$BASE_STACK" BucketName)
	aws cloudformation deploy --stack-name "$ALERTS_STACK" --template-file deploy/next/alerts.yaml --no-fail-on-empty-changeset \
		--parameter-overrides KekArn="$kek" BucketName="$b" AlertEmail="$email" ${management:+ManagementEvents="$management"} \
		EgressAlarmBytesPerHour="$egress"
	aws cloudformation deploy --region us-east-1 --stack-name "$ALERTS_STACK-iam" --template-file deploy/aws/iam-alerts.yaml --no-fail-on-empty-changeset \
		--parameter-overrides AlertEmail="$email"
	ALERT_EMAIL=$email
	alerts_state
	;;
guard)
	# Two stacks of policies, attached to nothing: which identity you work as is not
	# this script's to know, and a guard on one without an MFA device keeps it from
	# getting one.
	kek=$(output "$BASE_STACK" KekArn)
	b=$(output "$BASE_STACK" BucketName)
	logs=
	if there "$ALERTS_STACK"; then logs=$(output "$ALERTS_STACK" TrailBucketName); fi
	aws cloudformation deploy --stack-name "$GUARD_STACK" --template-file deploy/next/guard.yaml --capabilities CAPABILITY_IAM --no-fail-on-empty-changeset \
		--parameter-overrides KekArn="$kek" BucketName="$b" ${logs:+TrailBucketName="$logs"} ${GUARD_MFA_MAX_AGE:+AccessMfaMaxAge="$GUARD_MFA_MAX_AGE"}
	aws cloudformation deploy --stack-name "$GUARD_STACK-hosts" --template-file deploy/aws/instance-guard.yaml --capabilities CAPABILITY_IAM --no-fail-on-empty-changeset \
		--parameter-overrides KekSecret="$kek" ${GUARD_MFA_MAX_AGE:+AccessMfaMaxAge="$GUARD_MFA_MAX_AGE"}
	say "the policies are there and attached to nothing. Attach all three to the user or role you work as, once it has an MFA device and you have signed in with it (docs/deploy-next.md, \"The operator guard\"); for a role: attach-role-policy --role-name ROLE"
	for p in "$(output "$GUARD_STACK" OperatorGuardArn)" "$(output "$GUARD_STACK-hosts" OperatorInstanceGuardArn)" "$(output "$GUARD_STACK-hosts" OperatorDiskCopyGuardArn)"; do
		echo "  aws iam attach-user-policy --user-name USER --policy-arn $p"
	done
	;;
host)
	role=${1:?host master|relay|midway}
	type=$(type_of "$role") || exit 1
	aws cloudformation deploy --stack-name "$(stack_of "$role")" --template-file deploy/next/host.yaml \
		--capabilities CAPABILITY_IAM --no-fail-on-empty-changeset \
		--parameter-overrides Role="$role" BaseStack="$BASE_STACK" VpcId="$VPC_ID" SubnetId="$SUBNET_ID" \
		ImageId="$IMAGE_ID" InstanceType="$type"
	say "$role: $(instance_of "$role") at $(output "$(stack_of "$role")" PublicIp) (temporary address)"
	wait_ssm "$role"
	say "$role answers SSM"
	# The base stack names the master's role, which exists only now.
	if [ "$role" = master ]; then
		role_name=$(master_role) || exit 1
		[ -n "$role_name" ] || die "stack $MASTER_STACK has no InstanceRole"
		if [ "$(parameter "$BASE_STACK" MasterRoleName)" != "$role_name" ]; then
			deploy_base "$role_name" ||
				die "the master is there, but the base stack doesn't name its role ($role_name) yet, and install-master can't read the KEK before it does: run deploy-next.sh base, from a session with MFA if KEK_CHANGES_NEED_MFA is true (docs/deploy-next.md, \"Changes need MFA\")"
			say "the KEK and the backups are read by: $role_name; a session with MFA${KEK_READER_ROLE_ARN:+; $KEK_READER_ROLE_ARN}"
		fi
	fi
	;;
push)
	[ -f "$DIST/SHA256SUMS" ] || die "nothing built for $VERSION (deploy-next.sh build)"
	b=$(output "$BASE_STACK" BucketName)
	aws s3 sync --only-show-errors "$DIST" "s3://$b/artifacts/$VERSION/"
	say "pushed $VERSION to s3://$b/artifacts/$VERSION/"
	;;
install-master)
	# A new network is made only when asked for by name; without the flag
	# the host script refuses a host that has no store.
	case ${1:-} in --new-network) new_network=yes ;; '') new_network=no ;; *) die "install-master [--new-network]" ;; esac
	b=$(output "$BASE_STACK" BucketName)
	kek=$(output "$BASE_STACK" KekArn)
	case $HARDWARE_KEYS in enforce | warn) ;; *) die "HARDWARE_KEYS must be enforce or warn" ;; esac
	case $ALLOWED_AAGUIDS in *[!0-9a-fA-F,-]*) die "ALLOWED_AAGUIDS: AAGUIDs (UUIDs) separated by commas, nothing else" ;; esac
	roots= roots_sha=
	if [ -n "$ATTESTATION_ROOTS" ]; then
		[ -f "$ATTESTATION_ROOTS" ] || die "ATTESTATION_ROOTS: no file $ATTESTATION_ROOTS"
		grep -q 'BEGIN CERTIFICATE' "$ATTESTATION_ROOTS" || die "ATTESTATION_ROOTS: $ATTESTATION_ROOTS holds no certificate"
		# Like every other file the host installs, the roots are checked
		# there against a hash taken here, not believed for being in the
		# bucket.
		roots_sha=$(shasum -a 256 "$ATTESTATION_ROOTS" | cut -d' ' -f1)
		[ ${#roots_sha} -eq 64 ] || die "can't hash $ATTESTATION_ROOTS"
		roots=attestation-roots.pem
		aws s3 cp --only-show-errors "$ATTESTATION_ROOTS" "s3://$b/artifacts/$VERSION/$roots"
	fi
	if [ -z "$ATTESTATION_ROOTS" ] || [ -z "$ALLOWED_AAGUIDS" ]; then
		say "ATTESTATION_ROOTS or ALLOWED_AAGUIDS is not set in $ENVFILE: the files on the master host stay as they are (/etc/master/attestation-roots.pem, /etc/master/allowed-aaguids); until both hold something, no key counts as a hardware key"
	fi
	ssm master "aws s3 cp --only-show-errors s3://$b/artifacts/$VERSION/install-master.sh /root/install-master.sh && sh /root/install-master.sh '$b' '$VERSION' '$kek' '$CONTROL_HOST' '$MESH_DOMAIN' '$GATE_DOMAIN' '$MESH_CIDR' '$ADMIN' '$HARDWARE_KEYS' '$ALLOWED_AAGUIDS' '$roots' '$roots_sha'"
	ssm master "master config set relay_domain '$RELAY_DOMAIN' 2>&1 || true"
	;;
install-relay)
	b=$(output "$BASE_STACK" BucketName)
	fp=$(fingerprint) || exit 1
	ssm relay "aws s3 cp --only-show-errors s3://$b/artifacts/$VERSION/install-relay.sh /root/install-relay.sh && sh /root/install-relay.sh '$b' '$VERSION' '$CONTROL_HOST' '$RELAY_NAME' '$RELAY_CAP' '$fp'"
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
	fp=$(fingerprint) || exit 1
	ssm midway "aws s3 cp --only-show-errors s3://$b/artifacts/$VERSION/install-midway.sh /root/install-midway.sh && sh /root/install-midway.sh '$b' '$VERSION' '$CONTROL_HOST' '$MIDWAY_NAME' '$fp'"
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
	[ "$role" != master ] || say "until it is stopped, it puts daily backups of its own, older store beside the new master's"
	;;
status)
	for s in "$BASE_STACK" "$MASTER_STACK" "$RELAY_STACK" "$MIDWAY_STACK" "$ALERTS_STACK" "$GUARD_STACK"; do
		printf '%-18s %s\n' "$s" "$(aws cloudformation describe-stacks --stack-name "$s" --query 'Stacks[0].StackStatus' --output text 2>/dev/null || echo absent)"
	done
	aws ec2 describe-addresses --allocation-ids "$EIP_MASTER" "$EIP_RELAY" --query 'Addresses[].[AllocationId,PublicIp,InstanceId]' --output table
	alerts_state
	;;
sh)
	role=${1:?sh master|relay|midway}
	aws_exec ssm start-session --target "$(instance_of "$role")"
	;;
link)
	# Over an interactive session: what it prints reaches this terminal and
	# is not kept with a command's output, as `run` would keep it. Issuing a
	# link ends the user's earlier unused ones.
	user=${1:-$ADMIN}
	case $user in '' | *[!A-Za-z0-9._@-]*) die "link [USER]" ;; esac
	aws_exec ssm start-session --target "$(instance_of master)" --document-name AWS-StartInteractiveCommand \
		--parameters "$(python3 -I -c 'import json,sys; print(json.dumps({"command": ["sudo master user register-link " + sys.argv[1]]}))' "$user")"
	;;
run)
	role=${1:?run master|relay|midway CMD}
	shift
	case " $* " in *register-link* | *reset-keys* | *" recover "* | *" user add "*)
		die "that command prints a sign-in link, and Systems Manager keeps what \`run\` prints: use deploy-next.sh link [USER], or deploy-next.sh sh master"
		;;
	esac
	ssm "$role" "$*"
	;;
*)
	sed -n '4,26p' "$0" | sed 's/^# \{0,1\}//'
	exit 2
	;;
esac
