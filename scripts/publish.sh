#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Publish a client release for `subspace update` (spec §8):
#   1. build (scripts/release-docker.sh: scripts/release.sh in the pinned build image),
#      2. write the manifest and show every
#      platform's SHA-256, which is what gets signed,
#   3. sign it with both KMS release keys (Ed25519 + ML-DSA-65) as the MFA-gated
#      release role, 4. verify locally,
#   5. upload to the master host (artifact bucket, then Systems Manager) and publish
#      (master re-verifies everything before offering it to nodes).
# Nothing is asked after the signing step: one go-ahead there (a YubiKey touch, or the MFA
# code) and the release is signed, uploaded and offered.
#
# Usage: scripts/publish.sh vX.Y.Z [--no-upload | --manifest-only | --signed] [--mesh | --instance-connect]
#   --no-upload         build, sign and verify; leave the release in dist/release/vX.Y.Z
#   --manifest-only     build and write the manifest, then print how to sign it in the
#                       console (for operators whose only MFA is a security key or passkey)
#   --signed            don't build: verify dist/release/vX.Y.Z as signed that way, upload it
#   --mesh              upload with `subspace ssh` to a master that is a mesh node (the
#                       earlier deployment, deploy/aws/)
#   --instance-connect  that deployment's break-glass: upload through EC2 Instance Connect
#
# The version is a tag, and the commit is public: the script refuses to build unless HEAD is
# on origin/main and is the commit of the signed tag vX.Y.Z that origin has, because nothing
# else ties what nodes will run to something others can read. scripts/release-commit.sh
# checks it, and says how it goes without a network, whose signature it takes, and what
# SUBSPACE_RELEASE_ANY_COMMIT=1, which goes on without this, gives up.
#
# Who signs. The release keys let only the stack's ReleaseRole sign, and that role can only
# be assumed with MFA (deploy/aws/hyperspace.yaml). The script picks, in this order:
#   RELEASE_PROFILE=name   an AWS CLI profile that assumes the role with mfa_serial; the
#                          CLI asks for the code itself, after the hashes are shown, and
#                          caches the session.
#   a YubiKey              when profile subspace-release (RELEASE_YUBIKEY_PROFILE) has an
#                          mfa_serial and ykman finds the OATH account on an inserted key:
#                          scripts/release-mfa.sh sets both up once. After the hashes are
#                          shown, the key blinks; the touch is the go-ahead, its code goes
#                          to sts assume-role in a private temporary file (never on a
#                          command line, never printed), deleted after the call. It warns
#                          while the user has more than one MFA device (each one can
#                          assume the role). RELEASE_YUBIKEY=no skips this.
#   the current session    the script assumes the role with it. This works only when the
#                          session is MFA-authenticated; `aws login` sessions are not.
#   the current identity   only when the stack has no ReleaseRoleArn output yet (a stack
#                          from before the release role): it signs directly, as before.
# The script never asks for or prints a credential or an MFA code, and keeps a code only
# for the one call it is for.
#
# Who uploads. The current AWS session: it puts the release archive under artifacts/ in the
# base stack's bucket (BASE_STACK) and has Systems Manager run one command on the master
# host (MASTER_STACK's InstanceId output), which fetches the archive with the instance role,
# checks it against the SHA-256 written into that command, unpacks it as the master user
# and runs `master release publish`. The bucket is therefore not trusted with the archive,
# and neither it nor the session is trusted with the release: the master checks both
# signatures and every hash again. A session that may run commands on the master host can
# already do far more than offer a signed release, so this path gives it nothing new.
#
# With --mesh the master host is a mesh node, and the upload is one `subspace ssh`
# login to it as MASTER_SSH_USER@MASTER_NODE: it needs this machine's subspace
# daemon to be up, a policy that lets you log in there, and your security-key touch on the
# link the login prints. The upload needs no AWS session. That alone doesn't keep a stolen
# AWS session off the coordinator: the MFA-gated OperatorRole's Instance Connect path takes
# any MFA device of your identity, so attach the stack's OperatorIamGuard policy to it
# (docs/deploy-aws.md, section 1), which refuses a session without MFA the enrolment of a
# device of its own. --instance-connect is for when the mesh can't be used (the coordinator
# is what is being repaired): it pushes a throwaway key with EC2 Instance Connect, as
# OPERATOR_PROFILE if that is set (a profile for the stack's MFA-gated OperatorRole) and
# with the current session otherwise, and sends an AlertInstanceConnect email.
#
# Clients built elsewhere from the interface contract join the same manifest:
#   EXTRA_BINARIES="windows-amd64=/path/to/subspace.exe@<sha256>"
#                          space-separated <os>-<arch>=<file>@<sha256 in hex> entries; no
#                          spaces in paths. The hash is the one the build that made the file
#                          reported: the file is only added if it has it. Each is stored as
#                          <os>-<arch>/subspace, the name nodes ask for. A platform this
#                          repo builds can't be replaced.
# Re-publishing a version (to add such a binary) replaces its manifest on the coordinator;
# nodes already on that version don't install it again.
#
# Environment: RELEASE_REGION (default: the AWS CLI's region), RELEASE_PROFILE, RELEASE_YUBIKEY,
# RELEASE_YUBIKEY_PROFILE, RELEASE_OATH_ACCOUNT
# (default subspace-release), RELEASE_ROLE_ARN (skips the stack lookup), RELEASE_STACK (the
# stack with the release keys and the ReleaseRoleArn output, default hyperspace),
# BASE_STACK (default subspace-base), MASTER_STACK (default subspace-master),
# MASTER_INSTANCE (default: MASTER_STACK's InstanceId output), EXTRA_BINARIES; for --mesh
# MASTER_NODE (default coordinator) and MASTER_SSH_USER (default ec2-user); for
# --instance-connect MASTER_SSH_USER and OPERATOR_PROFILE; for
# the build, SUBSPACE_RELEASE_BUILD: docker (the default) builds the binaries and runs
# releasetool in the build image (deploy/build/Dockerfile: busybox and the Go toolchain,
# both pinned by hash), from the commit alone, so the release does not depend on the Go of
# this machine; native builds with scripts/release.sh and the toolchain named by
# SUBSPACE_RELEASE_GO and SUBSPACE_RELEASE_GO_OWNER, as before. Both give the same bytes
# (scripts/release-docker.sh --compare), and where this machine has a toolchain of its own
# that scripts/release.sh takes, the image's build is checked against a native one before
# anything is signed. For a release that second build is required
# (SUBSPACE_RELEASE_CROSSCHECK=require is this script's default): without a toolchain of the
# image's Go version on this machine nothing is signed. SUBSPACE_RELEASE_CROSSCHECK=auto
# makes it only where it can be made, and no never; the release then rests on the word of
# the image and of the Docker that ran it (scripts/release-docker.sh). A native build has no
# second one.
#
# What is signed. One commit, HEAD when the script starts, is what is built, what
# releasetool is built from and what the manifest names. The manifest is read once: that
# text is checked here, with the system's own tools, against the version, the commit, this
# machine's clock and the hash of every file in the release directory; and that text, not
# the file, goes to the release keys.
set -eu
# Nor a shell function from the environment: macOS's /bin/sh is bash, which defines a
# function for every exported one it finds there (BASH_FUNC_name%%), and a function named
# cp or [ runs in place of the tool or builtin whatever $PATH says. This script needs the
# rest of your environment (AWS settings), so it refuses them rather than starting afresh,
# checking with nothing a function could stand in for. Start it from a shell you trust:
# no script can defend against a caller that sets the variables a shell acts on before
# the script's first line (bash's SHELLOPTS and PS4, for one).
# (/usr/bin/env, at that path on macOS and Linux alike, lists it; the shell matches.)
case "
$(/usr/bin/env)" in
*"
BASH_FUNC_"*)
	/bin/echo "publish: the environment holds exported shell functions (BASH_FUNC_...); start scripts/publish.sh from a shell without them" >&2
	exit 1
	;;
"
") # nothing listed: no env to read
	/bin/echo "publish: can't read the environment with /usr/bin/env" >&2
	exit 1
	;;
esac
# The system's own tools, not whatever a process running as you put first on $PATH: a cp,
# tar, grep or git there could change what is built, shown, signed or uploaded. The AWS
# CLI, ykman, subspace and docker live elsewhere (Homebrew, ~/.local/bin, /usr/local/bin):
# each is looked up once on your $PATH, here, and then called by that path. They are only
# as safe as the directories they are in. The native build (scripts/release.sh) uses none
# of them; the build in the image is run by that docker, which is then as much a part of
# what is built as the toolchain is.
user_path=$PATH
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
for tool in aws ykman subspace docker; do
	found=$(PATH=$user_path; command -v "$tool" 2>/dev/null) || found=""
	case $found in /*) ;; *) found="" ;; esac
	eval "${tool}_bin=\$found"
done
aws() { "${aws_bin:?publish: no aws CLI on \$PATH}" "$@"; }
ykman() { "${ykman_bin:?publish: no ykman on \$PATH}" "$@"; }
subspace() { "${subspace_bin:?publish: no subspace CLI on \$PATH}" "$@"; }
cd "$(dirname "$0")/.."
# The commit this run is about: read once, and passed to every step that needs one. (HEAD
# can move while a build of minutes runs.)
commit=$(git rev-parse --verify --quiet "HEAD^{commit}") || { echo "publish: this repository has no commit" >&2; exit 1; }
usage="usage: scripts/publish.sh vX.Y.Z [--no-upload | --manifest-only | --signed] [--mesh | --instance-connect]"
version=${1:?$usage}
shift
mode="" via=ssm
for a in "$@"; do
	case $a in
	--no-upload | --manifest-only | --signed)
		[ -z "$mode" ] || { echo "$usage" >&2; exit 2; }
		mode=$a
		;;
	--mesh) via=mesh ;;
	--instance-connect) via=instance-connect ;;
	*) echo "$usage" >&2; exit 2 ;;
	esac
done
# The version becomes a directory name here and part of a command run as root on the
# master host: it is vX.Y.Z and nothing else.
case $version in
*[!v0-9.]* | "") version_ok=no ;;
*) version_ok=$(printf '%s\n' "$version" | grep -Ecx 'v[0-9]+\.[0-9]+\.[0-9]+' || true) ;;
esac
[ "$version_ok" = 1 ] || { echo "publish: '$version' is not a version (vX.Y.Z)" >&2; echo "$usage" >&2; exit 2; }
# The region of the master's stack: RELEASE_REGION, else the AWS CLI's own (AWS_REGION,
# AWS_DEFAULT_REGION, the profile in use), else the one release-mfa.sh saved in the
# release profile.
region=${RELEASE_REGION:-${AWS_REGION:-${AWS_DEFAULT_REGION:-}}}
[ -n "$region" ] || region=$(aws configure get region 2>/dev/null || true)
[ -n "$region" ] || region=$(aws configure get region --profile "${RELEASE_YUBIKEY_PROFILE:-subspace-release}" 2>/dev/null || true)
[ -n "$region" ] || { echo "publish: no AWS region: set RELEASE_REGION (or AWS_REGION) to the region of the master's stack" >&2; exit 2; }
instance=${MASTER_INSTANCE:-}
stack=${MASTER_STACK:-subspace-master}
base_stack=${BASE_STACK:-subspace-base}
release_stack=${RELEASE_STACK:-hyperspace}
bucket=""
node=${MASTER_NODE:-coordinator}
ssh_user=${MASTER_SSH_USER:-ec2-user}
out=dist/release/$version

# Where the release is built: see the header.
build=${SUBSPACE_RELEASE_BUILD:-docker}
case $build in
docker | native) ;;
*) echo "publish: SUBSPACE_RELEASE_BUILD is docker or native, not '$build'" >&2; exit 2 ;;
esac
# A release is built twice, or not signed: see the header.
SUBSPACE_RELEASE_CROSSCHECK=${SUBSPACE_RELEASE_CROSSCHECK:-require}
export SUBSPACE_RELEASE_CROSSCHECK
on_one_word="SUBSPACE_RELEASE_CROSSCHECK=auto goes on without the second build where it can't be made; the release then rests on the word of the image, and of the Docker that ran it, alone"
release_docker() {
	SUBSPACE_DOCKER=${docker_bin:?publish: no docker on \$PATH: the release is built in a container (SUBSPACE_RELEASE_BUILD=native builds with the Go of this machine)} \
		scripts/release-docker.sh "$@"
}

# releasetool writes and checks the manifest that gets signed. It runs where the build
# does: in the image, from the commit alone, with the image's toolchain
# (scripts/release-docker.sh --releasetool); or, for a native build, by scripts/release.sh
# with the build's own toolchain, emptied Go environment and fresh cache. Either way
# GOFLAGS, `go env -w` settings, a go.work, a planted cache entry or another `go` on $PATH
# can't swap its sources.
releasetool() {
	if [ "$build" = docker ]; then
		release_docker -r "$commit" --releasetool "$@"
	else
		scripts/release.sh --releasetool "$@"
	fi
}

# take_manifest reads the manifest of $out into $manifest and checks it: the one place that
# decides what the release keys may be asked to sign. It is releasetool's work, which may
# have run in a container; here it must be, to the letter, the manifest this machine makes
# of the version, the commit and the files of $out (their hashes and sizes as they are
# here), with the time releasetool gave it, and that time must be now by this machine's
# clock: it is the sequence nodes compare, so a manifest from a clock that is ahead would
# make them refuse the releases after it, and one from a clock that is behind would be
# refused itself. (Its Go version is what releasetool says of itself; only its form is
# checked.)
utc() { date -u -r "$1" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d "@$1" +%Y-%m-%dT%H:%M:%SZ; }
manifest_life=$((180 * 86400)) # core/release: DefaultManifestLife
manifest=""
take_manifest() {
	manifest=$(cat "$out/manifest.json") && [ -n "$manifest" ] || { echo "publish: no manifest in $out" >&2; exit 1; }
	seq=${manifest#*'"sequence":'} seq=${seq%%,*}
	gov=${manifest#*'"go":"'} gov=${gov%%'"'*}
	case $seq in [1-9]?????????) case $seq in *[!0-9]*) seq=0 ;; esac ;; *) seq=0 ;; esac
	case $gov in *[!0-9a-z.]*) gov=none ;; go1.*) ;; *) gov=none ;; esac
	# The files in the order releasetool lists them, by name.
	files=$(
		LC_ALL=C
		export LC_ALL
		sep=""
		for f in "$out"/*-*/subspace; do
			p=$(basename "$(dirname "$f")")
			h=$(shasum -a 256 "$f")
			printf '%s{"os":"%s","arch":"%s","name":"subspace","sha256":"%s","size":%s}' \
				"$sep" "${p%%-*}" "${p#*-}" "${h%% *}" "$(wc -c <"$f" | tr -d ' ')"
			sep=,
		done
	)
	want=$(printf '{"version":"%s","created":"%s","expires":"%s","sequence":%s,"commit":"%s","go":"%s","files":[%s]}' \
		"$version" "$(utc "$seq")" "$(utc $((seq + manifest_life)))" "$seq" "$commit" "$gov" "$files")
	[ "$manifest" = "$want" ] || {
		printf 'publish: %s is not the manifest of what is in %s; nothing was signed\n  it is:     %s\n  should be: %s\n' \
			"$out/manifest.json" "$out" "$manifest" "$want" >&2
		exit 1
	}
	now=$(date +%s)
	[ "$seq" -ge $((now - 900)) ] && [ "$seq" -le $((now + 60)) ] || {
		echo "publish: the manifest was made at $(utc "$seq") by the clock where releasetool ran, and this machine's clock says $(utc "$now"); nothing was signed. If this machine is right, the clock of Docker's virtual machine is not: restart Docker and publish again" >&2
		exit 1
	}
}

# sign_args KEY-ALIAS ALGORITHM MANIFEST: the `aws kms sign` arguments, one per line.
sign_args() {
	printf '%s\n' kms sign --region "$region" --key-id "alias/$1" --message "fileb://$3" \
		--message-type RAW --signing-algorithm "$2" --query Signature --output text
}

role_arn=""
find_role() {
	role_arn=${RELEASE_ROLE_ARN:-$(aws cloudformation describe-stacks --region "$region" --stack-name "$release_stack" \
		--query "Stacks[0].Outputs[?OutputKey=='ReleaseRoleArn'].OutputValue | [0]" --output text 2>/dev/null || true)}
	case $role_arn in arn:*:role/*) ;; *) role_arn="" ;; esac
}

mfa_help() { # $1 = the error from sts assume-role
	me=$(aws sts get-caller-identity --query Arn --output text 2>/dev/null || echo "unknown (is the session still valid?)")
	serial=$(aws iam list-mfa-devices --query "MFADevices[?contains(SerialNumber, ':mfa/')].SerialNumber | [0]" --output text 2>/dev/null || true)
	totp="it is on this user already"
	case $serial in
	arn:*) ;;
	*)
		serial="arn:aws:iam::ACCOUNT:mfa/DEVICE"
		totp="none found on this user; add one in the IAM console under Security credentials"
		;;
	esac
	cat >&2 <<EOF
publish: can't assume the release role, so nothing was built or signed.
  role:     $role_arn
  session:  $me
  error:    $1

Release signing needs MFA: the release keys let only this role sign, and the role can only
be assumed with a recent MFA sign-in. An 'aws login' or access-key session doesn't carry
one. Two ways to sign:

1. An authenticator-app (TOTP) MFA device ($totp).
   Set a profile up once; the AWS CLI then asks for the code each time:

     aws configure set profile.subspace-release.role_arn $role_arn
     aws configure set profile.subspace-release.source_profile ${AWS_PROFILE:-default}
     aws configure set profile.subspace-release.mfa_serial $serial
     RELEASE_PROFILE=subspace-release scripts/publish.sh $version $mode

2. A security key or passkey. These can't answer an MFA prompt from the CLI, so sign in
   the console, where the sign-in itself is the MFA:

     scripts/publish.sh $version --manifest-only     # prints the console steps
     scripts/publish.sh $version --signed            # afterwards: verify and upload
EOF
}

# How to sign: profile, role (credentials in k/s/t, never exported) or direct. Decided
# before the build, so a session without MFA is found out at once; nothing is asked of the
# operator and nothing is signed until the hashes have been shown (confirm_signer, sign).
signer=direct k="" s="" t="" yk_serial="" yk_dev=""
yk_profile=${RELEASE_YUBIKEY_PROFILE:-subspace-release}
yk_account=${RELEASE_OATH_ACCOUNT:-subspace-release}

# find_yubikey: the YubiKey path is usable when the profile names an MFA device and an
# inserted YubiKey holds the account (listing it needs no touch).
find_yubikey() {
	[ "${RELEASE_YUBIKEY:-yes}" != no ] && [ -n "$ykman_bin" ] || return 1
	yk_serial=$(aws configure get mfa_serial --profile "$yk_profile" 2>/dev/null) || return 1
	case $yk_serial in arn:*:mfa/*) ;; *) return 1 ;; esac
	for d in $(ykman list --serials 2>/dev/null); do
		# A key with an OATH password that this Mac doesn't remember asks for it here.
		if ykman --device "$d" oath accounts list 2>/dev/null | grep -q ":$yk_account\$"; then
			yk_dev=$d
			return 0
		fi
	done
	echo "publish: profile $yk_profile signs with a YubiKey, but no inserted YubiKey holds '$yk_account'; insert one, or RELEASE_YUBIKEY=no for the other ways" >&2
	exit 1
}

# warn_mfa_devices: every MFA device of the user can assume the release role, so one left
# behind (a lost or retired YubiKey's) still signs.
warn_mfa_devices() {
	n=$(aws iam list-mfa-devices --query 'length(MFADevices)' --output text 2>/dev/null || true)
	case $n in
	'' | 0 | 1 | *[!0-9]*) ;;
	*) echo "publish: WARNING: your IAM user has $n MFA devices, and each can assume the release role; remove the ones you no longer use (scripts/release-mfa.sh --replace removes the old one)" >&2 ;;
	esac
}

pick_signer() {
	if [ -z "${RELEASE_PROFILE:-}" ] && find_yubikey; then
		role_arn=$(aws configure get role_arn --profile "$yk_profile")
		signer=yubikey
		warn_mfa_devices
		return
	fi
	if [ -n "${RELEASE_PROFILE:-}" ]; then
		signer=profile
		aws configure get role_arn --profile "$RELEASE_PROFILE" >/dev/null 2>&1 ||
			{ echo "publish: RELEASE_PROFILE=$RELEASE_PROFILE is not an AWS CLI profile with a role_arn; nothing was built or signed" >&2; exit 1; }
		return
	fi
	find_role
	if [ -z "$role_arn" ]; then
		echo "note: stack $release_stack has no ReleaseRoleArn output; signing with the current credentials"
		return
	fi
	errf=$(mktemp)
	if creds=$(aws sts assume-role --role-arn "$role_arn" --duration-seconds 1800 \
		--role-session-name "publish-$(printf %s "$version" | tr -c 'A-Za-z0-9.-' _)" \
		--query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text 2>"$errf"); then
		rm -f "$errf"
		set -- $creds
		k=$1 s=$2 t=$3 signer=role
		return
	fi
	err=$(tr '\n' ' ' <"$errf")
	rm -f "$errf"
	mfa_help "$err"
	exit 1
}

# confirm_signer says who is about to sign what was just shown. With a profile this is
# where the AWS CLI asks for the MFA code: entering it is the operator's go-ahead.
confirm_signer() {
	case $signer in
	profile)
		who=$(aws sts get-caller-identity --profile "$RELEASE_PROFILE" --query Arn --output text) ||
			{ echo "publish: no credentials from RELEASE_PROFILE=$RELEASE_PROFILE; nothing was signed" >&2; exit 1; }
		echo "signing as $who"
		;;
	role) echo "signing as $role_arn" ;;
	yubikey)
		echo "To sign the release above as $role_arn, touch YubiKey $yk_dev when it blinks (Ctrl-C to stop)."
		code=$(ykman --device "$yk_dev" oath accounts code --single "$yk_account") ||
			{ echo "publish: no code from the YubiKey; nothing was signed" >&2; exit 1; }
		# The code goes to the AWS CLI in a private file, not on its command line (where
		# ps shows it); printf is a shell builtin.
		cdir=$(mktemp -d)
		chmod 700 "$cdir"
		errf=$cdir/err
		(umask 077 && printf '{"RoleArn":"%s","RoleSessionName":"publish-%s","DurationSeconds":900,"SerialNumber":"%s","TokenCode":"%s"}' \
			"$role_arn" "$(printf %s "$version" | tr -c 'A-Za-z0-9.-' _)" "$yk_serial" "$code" >"$cdir/in.json")
		code=""
		if creds=$(aws sts assume-role --cli-input-json "file://$cdir/in.json" \
			--query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text 2>"$errf"); then
			rm -rf "$cdir"
			set -- $creds
			k=$1 s=$2 t=$3 signer=role
			echo "signing as $role_arn"
		else
			err=$(tr '\n' ' ' <"$errf")
			rm -rf "$cdir"
			echo "publish: the release role refused the YubiKey's code, so nothing was signed: $err" >&2
			exit 1
		fi
		;;
	esac
}

# sign asks a release key to sign $manifest, the text take_manifest read and checked: the
# AWS CLI gets it on standard input. It used to be given the file's name, and whatever the
# file held by the time of the touch was signed.
sign() { # key-alias algorithm out
	f=$out/$3
	set -- $(sign_args "$1" "$2" /dev/stdin)
	case $signer in
	profile) sig=$(printf %s "$manifest" | aws --profile "$RELEASE_PROFILE" "$@") ;;
	role) sig=$(printf %s "$manifest" | AWS_ACCESS_KEY_ID=$k AWS_SECRET_ACCESS_KEY=$s AWS_SESSION_TOKEN=$t "$aws_bin" "$@") ;;
	*) sig=$(printf %s "$manifest" | aws "$@") ;;
	esac || {
		echo "publish: signing failed (above). If the key policy refused it, the stack now requires the release role: see the header of this script." >&2
		exit 1
	}
	printf %s "$sig" | base64 -d >"$f"
}

# remote_script prints what runs on the coordinator, as $ssh_user, with the release
# tarball on its standard input. The tarball is never written to a shared directory: it is
# unpacked, as the master user, straight into a directory that mktemp -d makes under
# master's own incoming directory, and that goes away again whatever happens.
remote_script() {
	cat <<EOF
set -eu
incoming=/var/lib/master/incoming
sudo -u master mkdir -p -m 0750 "\$incoming"
dir=\$(sudo -u master mktemp -d "\$incoming/publish.XXXXXXXX")
case \${dir#"\$incoming"/publish.} in "\$dir" | *[!A-Za-z0-9]* | "") echo "publish: unexpected staging directory '\$dir'" >&2; exit 1 ;; esac
trap 'sudo -u master rm -rf "\$dir"' EXIT
sudo -u master tar -xzf - -C "\$dir"
sudo master release publish "\$dir/$version"
sudo master release list
EOF
}

# ssm_script KEY SHA256 prints what the master host runs as root. The archive is fetched
# to a file of root's, checked against the hash from this machine, and only then handed to
# tar, which runs as the master user in a directory that mktemp -d makes under master's own
# incoming directory. Root changes nothing in there: the master user owns /var/lib/master
# and could have put a link where root expects a directory, so that user makes and removes
# these directories itself.
ssm_script() {
	cat <<EOF
set -eu
umask 077
incoming=/var/lib/master/incoming
dir=
tgz=\$(mktemp)
trap 'rm -f "\$tgz"; [ -z "\$dir" ] || runuser -u master -- rm -rf "\$dir"' EXIT
aws s3 cp --only-show-errors "s3://$bucket/$1" "\$tgz"
echo "$2  \$tgz" | sha256sum -c - >/dev/null
runuser -u master -- mkdir -p -m 0750 "\$incoming"
dir=\$(runuser -u master -- mktemp -d "\$incoming/publish.XXXXXXXX")
case \${dir#"\$incoming"/publish.} in "\$dir" | *[!A-Za-z0-9]* | "") echo "publish: unexpected staging directory '\$dir'" >&2; exit 1 ;; esac
runuser -u master -- tar -xzf - -C "\$dir" <"\$tgz"
master release publish "\$dir/$version"
master release list
EOF
}

# upload_ssm asks nothing of the operator. The command reaches Systems Manager as base64
# (letters, digits, + / =), so its parameters need no JSON escaping; what it decodes to is
# ssm_script above.
upload_ssm() {
	key=artifacts/releases/$version.tgz
	if [ -x /usr/bin/sha256sum ]; then
		sum=$(sha256sum "$work/release.tgz")
	else
		sum=$(shasum -a 256 "$work/release.tgz")
	fi
	sum=${sum%% *}
	case $sum in *[!0-9a-f]* | "") echo "publish: no SHA-256 of the release archive" >&2; exit 1 ;; esac
	echo "uploading to s3://$bucket/$key; publishing on $instance through Systems Manager"
	aws s3 cp --region "$region" --only-show-errors "$work/release.tgz" "s3://$bucket/$key"
	printf '{"commands":["echo %s | base64 -d | sh"],"executionTimeout":["600"]}' \
		"$(ssm_script "$key" "$sum" | base64 | tr -d '\n')" >"$work/params.json"
	cid=$(aws ssm send-command --region "$region" --instance-ids "$instance" --document-name AWS-RunShellScript \
		--comment "publish $version" --parameters "file://$work/params.json" --query Command.CommandId --output text)
	case $cid in *[!0-9a-f-]* | "") echo "publish: Systems Manager did not take the command (got '$cid')" >&2; exit 1 ;; esac
	n=0
	while :; do
		st=$(aws ssm get-command-invocation --region "$region" --command-id "$cid" --instance-id "$instance" \
			--query Status --output text 2>/dev/null || echo Pending)
		case $st in Pending | InProgress | Delayed) ;; *) break ;; esac
		n=$((n + 1))
		[ "$n" -lt 240 ] || { echo "publish: command $cid on $instance did not finish in 12 minutes; the release is signed and in $out" >&2; exit 1; }
		sleep 3
	done
	aws ssm get-command-invocation --region "$region" --command-id "$cid" --instance-id "$instance" \
		--query StandardOutputContent --output text
	[ "$st" = Success ] || {
		aws ssm get-command-invocation --region "$region" --command-id "$cid" --instance-id "$instance" \
			--query StandardErrorContent --output text >&2 || true
		echo "publish: the master host did not publish $version (command $cid: $st); the release is signed and in $out, and --signed uploads it again" >&2
		exit 1
	}
}

upload_mesh() {
	echo "uploading to $ssh_user@$node over the mesh; approve the login with your security key when subspace asks"
	subspace ssh "$ssh_user@$node" -- "$(remote_script)" <"$work/release.tgz"
}

# upload_instance_connect is the break-glass path. The host key of a host reached this way
# can't be known in advance, so the first one seen through the tunnel is accepted; the
# tunnel itself ends at the instance AWS was asked for.
upload_instance_connect() {
	as="with the current AWS session, which carries no MFA"
	[ -z "${OPERATOR_PROFILE:-}" ] || as="as profile $OPERATOR_PROFILE"
	cat >&2 <<EOF
publish: BREAK-GLASS: uploading through EC2 Instance Connect, not over the mesh
publish: ($as; this sends an AlertInstanceConnect email).
EOF
	ssh-keygen -q -t ed25519 -N '' -f "$work/k"
	aws ${OPERATOR_PROFILE:+--profile "$OPERATOR_PROFILE"} ec2-instance-connect send-ssh-public-key --region "$region" \
		--instance-id "$instance" --instance-os-user "$ssh_user" --ssh-public-key "file://$work/k.pub" --output text >/dev/null
	# ssh runs this through a shell: the CLI by the path found above, quoted.
	case $aws_bin in *\'*) echo "publish: the aws CLI's path ($aws_bin) holds a quote" >&2; exit 1 ;; esac
	proxy="'$aws_bin' ${OPERATOR_PROFILE:+--profile $OPERATOR_PROFILE} ec2-instance-connect open-tunnel --region $region --instance-id $instance"
	ssh -i "$work/k" -o IdentitiesOnly=yes -o UserKnownHostsFile="$work/kh" -o StrictHostKeyChecking=accept-new \
		-o ProxyCommand="$proxy" "$ssh_user@$instance" "$(remote_script)" <"$work/release.tgz"
}

# Whatever can't work is said before the build, not after it.
case $mode in
"" | --signed)
	if [ "$via" = ssm ]; then
		bucket=$(aws cloudformation describe-stacks --region "$region" --stack-name "$base_stack" \
			--query "Stacks[0].Outputs[?OutputKey=='BucketName'].OutputValue | [0]" --output text 2>/dev/null || true)
		# The bucket's name and the instance id end up in a command run as root on the host.
		case $bucket in *[!a-z0-9.-]* | "") echo "publish: no artifact bucket: check the $base_stack stack's BucketName output (BASE_STACK names the stack; got '$bucket')" >&2; exit 2 ;; esac
	fi
	if [ "$via" = mesh ]; then
		[ -n "$subspace_bin" ] || {
			cat >&2 <<EOF
publish: the upload goes over the mesh and needs the subspace CLI on this machine
publish: (subspace ssh $ssh_user@$node). Without it: --no-upload stops after signing and
publish: leaves the release in $out.
EOF
			exit 1
		}
	else
		# No built-in default: the master host is the stack's InstanceId output.
		[ -n "$instance" ] || instance=$(aws cloudformation describe-stacks --region "$region" --stack-name "$stack" \
			--query "Stacks[0].Outputs[?OutputKey=='InstanceId'].OutputValue | [0]" --output text 2>/dev/null || true)
		# These two end up in a command line that ssh hands to a shell.
		case $instance in i-*[!0-9a-f]* | i- | [!i]* | i[!-]* | "") echo "publish: no master instance id: set MASTER_INSTANCE, or check the $stack stack's InstanceId output (got '$instance')" >&2; exit 2 ;; esac
		case ${OPERATOR_PROFILE:-x} in *[!A-Za-z0-9_.-]*) echo "publish: OPERATOR_PROFILE may hold letters, digits, '_', '.' and '-' only" >&2; exit 2 ;; esac
	fi
	;;
esac
# What builds the release and runs releasetool: the image (built now if it is not there
# yet), or the toolchain of this machine (scripts/release.sh).
if [ "$build" = docker ]; then
	release_docker --image >/dev/null
	if [ "$SUBSPACE_RELEASE_CROSSCHECK" = require ] && [ "$mode" != --signed ]; then
		scripts/release.sh --check-env >/dev/null || {
			echo "publish: a release is built in the image and again with this machine's own Go toolchain, and scripts/release.sh takes none here (above); nothing was built or signed. $on_one_word" >&2
			exit 1
		}
	fi
else
	scripts/release.sh --check-env >/dev/null
fi

if [ "$mode" = --signed ]; then
	for f in manifest.json manifest.sig.ed25519 manifest.sig.mldsa65; do
		[ -s "$out/$f" ] || { echo "publish: $out/$f is missing; run --manifest-only first and sign the manifest" >&2; exit 1; }
	done
else
	build_changes() { git status --porcelain -- core client go.mod go.sum scripts/release.sh scripts/release-docker.sh scripts/releasetool deploy/build; }
	[ -z "$(build_changes)" ] ||
		{ echo "uncommitted changes in what the release is built from (core, client, go.mod, go.sum, the release scripts); commit first"; exit 1; }
	[ ! -e go.work ] && [ ! -e go.work.sum ] ||
		{ echo "publish: remove go.work: a release is built from this module alone"; exit 1; }
	# The build itself runs with GOFLAGS, the user's go env file and any go.work switched
	# off (scripts/release.sh), so nothing outside the tree swaps sources at build time.
	# A version is all a node knows about what it runs: it has to name a commit that others
	# can read (see the header).
	scripts/release-commit.sh "$commit" "$version" ||
		{ echo "publish: $version is not a release of the public history (above); nothing was built or signed" >&2; exit 1; }
	[ "$mode" = --manifest-only ] || pick_signer

	if [ "$build" = docker ]; then
		# Into a directory of this build's own: nothing else under dist is emptied for it
		# (scripts/release.sh, building natively, empties dist).
		built=dist/release/.build-$version
		rm -rf "$built"
		release_docker -r "$commit" -o "$built" "$version" >/dev/null || {
			echo "publish: no build (above); nothing was signed" >&2
			[ "$SUBSPACE_RELEASE_CROSSCHECK" != require ] || echo "publish: if all that is missing is the second build on this machine: $on_one_word" >&2
			exit 1
		}
	else
		scripts/release.sh "$version" >/dev/null
		built=dist
		# This build is of what is on disk: it must still be the commit.
		[ "$(git rev-parse HEAD)" = "$commit" ] && [ -z "$(build_changes)" ] ||
			{ echo "publish: the checkout changed during the build; nothing was signed" >&2; exit 1; }
	fi
	rm -rf "$out" && mkdir -p "$out"
	for d in "$built"/*_*/; do
		plat=$(basename "$d" | tr _ -)
		[ -f "$d/subspace" ] || continue
		mkdir -p "$out/$plat" && cp "$d/subspace" "$out/$plat/subspace"
	done
	[ "$build" != docker ] || rm -rf "$built"
	for e in ${EXTRA_BINARIES:-}; do
		releasetool add "$out" "$e" || {
			echo "publish: EXTRA_BINARIES entries are <os>-<arch>=<file>@<sha256>; the hash is the one the file's own build reported" >&2
			exit 1
		}
		# releasetool compared the hash, perhaps in the image; what it left here has it too.
		h=$(shasum -a 256 "$out/${e%%=*}/subspace")
		[ "${h%% *}" = "$(printf %s "${e##*@}" | tr A-F a-f)" ] ||
			{ echo "publish: $out/${e%%=*}/subspace is not the file with the hash given for it; nothing was signed" >&2; exit 1; }
	done
	releasetool manifest "$version" "$out" "$commit"
	take_manifest
fi

# What is about to be signed (or, with --signed, was signed in the console): every
# platform's hash, checked against the files, before any signature is asked for.
echo
releasetool show "$out"
echo

if [ "$mode" = --manifest-only ]; then
	find_role
	where="the stack's ReleaseRoleArn output"
	if [ -n "$role_arn" ]; then
		acct=$(printf %s "$role_arn" | cut -d: -f5)
		where="https://signin.aws.amazon.com/switchrole?account=$acct&roleName=${role_arn##*/}"
	fi
	cat <<EOF
manifest written: $out/manifest.json

Sign it in the console as the release role, if the hashes above are the ones you expect:
  1. Sign in with your security key (a fresh sign-in: the role refuses an old one), then
     switch role: $where
  2. Open CloudShell in $region, upload manifest.json (Actions > Upload file), and run:

     aws $(sign_args subspace-release-ed25519 ED25519_SHA_512 manifest.json | tr '\n' ' ')| base64 -d > manifest.sig.ed25519
     aws $(sign_args subspace-release-mldsa65 ML_DSA_SHAKE_256 manifest.json | tr '\n' ' ')| base64 -d > manifest.sig.mldsa65

  3. Download both .sig files (Actions > Download file) into $out/
  4. scripts/publish.sh $version --signed
EOF
	exit 0
fi

if [ "$mode" != --signed ]; then
	confirm_signer
	sign subspace-release-ed25519 ED25519_SHA_512 manifest.sig.ed25519
	sign subspace-release-mldsa65 ML_DSA_SHAKE_256 manifest.sig.mldsa65
fi
releasetool verify "$out"

[ "$mode" = --no-upload ] && { echo "signed release in $out (not uploaded)"; exit 0; }

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
COPYFILE_DISABLE=1 tar --no-xattrs -C dist/release -czf "$work/release.tgz" "$version"
case $via in
ssm) upload_ssm ;;
mesh) upload_mesh ;;
*) upload_instance_connect ;;
esac
