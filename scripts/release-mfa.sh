#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# One-time setup for signing releases from the command line with YubiKeys, so that
# `scripts/publish.sh vX.Y.Z` signs, verifies and uploads in one go.
#
# The release role can only be assumed with MFA (deploy/aws/hyperspace.yaml), and from the
# CLI the only MFA AWS accepts is a 6-digit TOTP code: passkeys and FIDO security keys work
# in the console only. This script puts one TOTP MFA device on the IAM user and loads its
# secret into the OATH application of each of your YubiKeys, with touch required, so a
# code only ever comes with a touch. Then it activates the device with two codes, checks
# that the release role accepts the device, and writes an AWS CLI profile (default name
# subspace-release) that publish.sh finds.
#
# Usage: scripts/release-mfa.sh [--replace [--keep-old]]
#   --replace   set up a new device even though the profile already names one (to add or
#               replace YubiKeys: the secret isn't kept, so every key is loaded again). Once
#               the new device works, the old one is deactivated and deleted, so a lost or
#               retired key stops making codes.
#   --keep-old  with --replace: leave the old device active.
#
# MFA for the setup itself. The stack's OperatorIamGuard policy, attached to your everyday
# identity (docs/deploy-aws.md, section 1), refuses MFA-device changes to any session
# without MFA: otherwise whoever held that session could enrol a device of their own.
#   - With --replace, and a YubiKey that holds the current device, the script first gets an
#     MFA session with that device's code (sts get-session-token, which needs long-term
#     access keys), and makes, activates, checks and removes devices from the CLI.
#   - Otherwise (the first device, or an `aws login` session, which can't get one), the
#     device is made in the console, where your security-key sign-in is the MFA: the script
#     says what to click, reads the secret key the console shows from the terminal (not
#     echoed), loads it onto the YubiKeys and prints the two activation codes for the
#     console. With --replace it then waits until you have removed the old device there.
#
# The secret: held in this script's memory and handed to ykman through a pipe; it is never
# written to a file or printed. (From the CLI, AWS writes it to a pipe; from the console it
# passes through the page and your clipboard if you copy it.) AWS keeps it too, and anyone
# who copies it during setup can make codes without a YubiKey: it is as safe as this machine
# and browser are at setup time. MFA codes go to the AWS CLI in a private temporary file
# (--cli-input-json), not on its command line, and are deleted after the call.
#
# Environment: AWS_PROFILE (the profile whose user gets the device, default "default"),
# RELEASE_PROFILE_NAME (default subspace-release), RELEASE_OATH_ACCOUNT (the account name
# on the YubiKeys, default subspace-release), RELEASE_STACK (the stack with the
# ReleaseRoleArn output, default hyperspace), RELEASE_REGION
# (the stack's region; default: the AWS CLI's own).
#
# Like scripts/publish.sh it works with the system's own tools, not with ones put first on
# $PATH, and refuses an environment with exported shell functions: the secret passes
# through them. The AWS CLI and ykman are looked up on $PATH once and called by that path.
set -eu
case "
$(/usr/bin/env)" in
*"
BASH_FUNC_"*)
	/bin/echo "release-mfa: the environment holds exported shell functions (BASH_FUNC_...); start scripts/release-mfa.sh from a shell without them" >&2
	exit 1
	;;
"
")
	/bin/echo "release-mfa: can't read the environment with /usr/bin/env" >&2
	exit 1
	;;
esac
aws_bin=$(command -v aws 2>/dev/null) || aws_bin=""
ykman_bin=$(command -v ykman 2>/dev/null) || ykman_bin=""
case $aws_bin in /*) ;; *) aws_bin="" ;; esac
case $ykman_bin in /*) ;; *) ykman_bin="" ;; esac
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
aws() { "${aws_bin:?release-mfa: no aws CLI on \$PATH}" "$@"; }
ykman() { "${ykman_bin:?release-mfa: no ykman on \$PATH}" "$@"; }
cd "$(dirname "$0")/.."
# The region of the master's stack: RELEASE_REGION, else the AWS CLI's own (AWS_REGION,
# AWS_DEFAULT_REGION, the profile in use), else the one release-mfa.sh saved in the
# release profile.
region=${RELEASE_REGION:-${AWS_REGION:-${AWS_DEFAULT_REGION:-}}}
[ -n "$region" ] || region=$(aws configure get region 2>/dev/null || true)
[ -n "$region" ] || region=$(aws configure get region --profile "${RELEASE_PROFILE_NAME:-subspace-release}" 2>/dev/null || true)
[ -n "$region" ] || { echo "release-mfa: no AWS region: set RELEASE_REGION (or AWS_REGION) to the region of the master's stack" >&2; exit 2; }
stack=${RELEASE_STACK:-hyperspace}
profile=${RELEASE_PROFILE_NAME:-subspace-release}
account=${RELEASE_OATH_ACCOUNT:-subspace-release}
source_profile=${AWS_PROFILE:-default}
replace=no keep_old=no
for a in "$@"; do
	case $a in
	--replace) replace=yes ;;
	--keep-old) keep_old=yes ;;
	*) echo "usage: scripts/release-mfa.sh [--replace [--keep-old]]" >&2; exit 2 ;;
	esac
done
[ $keep_old = no ] || [ $replace = yes ] || { echo "release-mfa: --keep-old goes with --replace" >&2; exit 2; }

[ -n "$ykman_bin" ] || { echo "release-mfa: needs ykman (brew install ykman)" >&2; exit 1; }
user=$(aws iam get-user --query User.UserName --output text) ||
	{ echo "release-mfa: no AWS session (aws login first)" >&2; exit 1; }
role_arn=${RELEASE_ROLE_ARN:-$(aws cloudformation describe-stacks --region "$region" --stack-name "$stack" \
	--query "Stacks[0].Outputs[?OutputKey=='ReleaseRoleArn'].OutputValue | [0]" --output text)}
case $role_arn in arn:*:role/*) ;; *) echo "release-mfa: stack $stack has no ReleaseRoleArn output" >&2; exit 1 ;; esac

old=$(aws configure get mfa_serial --profile "$profile" 2>/dev/null || true)
if [ -n "$old" ] && [ $replace = no ]; then
	cat <<EOF
Profile $profile already signs with $old.
To load more YubiKeys, the secret would be needed again, and it isn't kept: run
  scripts/release-mfa.sh --replace
with every key you want. The old device is removed once the new one works.
EOF
	exit 0
fi

umask 077
dir=$(mktemp -d)
chmod 700 "$dir"
serial="" enabled=no seed="" mk="" ms="" mt=""
cleanup() {
	seed=""
	stty echo 2>/dev/null || true
	rm -rf "$dir"
	if [ -n "$serial" ] && [ $enabled = no ] && [ -n "$mk" ]; then
		aws_mfa iam delete-virtual-mfa-device --serial-number "$serial" >/dev/null 2>&1 &&
			echo "release-mfa: removed the unfinished MFA device $serial" >&2
	fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

# aws_mfa runs the AWS CLI with the MFA session, once there is one (never exported).
aws_mfa() {
	if [ -n "$mk" ]; then
		AWS_ACCESS_KEY_ID=$mk AWS_SECRET_ACCESS_KEY=$ms AWS_SESSION_TOKEN=$mt "$aws_bin" "$@"
	else
		aws "$@"
	fi
}

# with_input NAME JSON CMD...: CMD with --cli-input-json from a private file holding JSON
# (which may hold an MFA code), deleted after the call. printf is a shell builtin: the
# JSON is on no command line.
with_input() {
	f=$dir/$1
	printf '%s' "$2" >"$f"
	shift 2
	rc=0
	"$@" --cli-input-json "file://$f" || rc=$?
	rm -f "$f"
	return $rc
}

# code DEVICE: a code from the OATH account on YubiKey DEVICE (a touch).
code() { ykman --device "$1" oath accounts code --single "$account" </dev/null; }

# next_period: wait until a new 30-second TOTP period has begun since $1 (epoch seconds),
# so the next code differs from the last one.
next_period() {
	w=$((($1 / 30 + 1) * 30 + 1 - $(date +%s)))
	[ "$w" -le 0 ] || sleep "$w"
}

# a_key_with LIST: the serial of an inserted YubiKey that is in LIST (space-separated), or
# of one holding the account if LIST is "any".
a_key_with() {
	for s in $(ykman list --serials 2>/dev/null); do
		case $1 in
		any) ykman --device "$s" oath accounts list 2>/dev/null </dev/null | grep -q ":$account\$" && { echo "$s"; return 0; } ;;
		*) case " $1 " in *" $s "*) echo "$s"; return 0 ;; esac ;;
		esac
	done
	return 1
}

# An MFA session from the current device, for --replace (needs long-term access keys).
mode=console
if [ -n "$old" ] && dev=$(a_key_with any); then
	echo "To set up the new device from the command line, touch YubiKey $dev when it blinks (a code from the current device)."
	c=$(code "$dev") || c=""
	if [ -n "$c" ] && creds=$(with_input sess.json "{\"SerialNumber\":\"$old\",\"TokenCode\":\"$c\",\"DurationSeconds\":900}" \
		aws sts get-session-token --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text 2>"$dir/err"); then
		set -- $creds
		mk=$1 ms=$2 mt=$3 mode=cli
	else
		echo "release-mfa: no MFA session from the current device ($(tr '\n' ' ' <"$dir/err" 2>/dev/null)); continuing in the console" >&2
	fi
	c=""
fi

name="$profile-$(date -u +%Y%m%dT%H%M%SZ)"
if [ $mode = cli ]; then
	# AWS writes the secret to the file named; /dev/fd/3 is the pipe of this command
	# substitution, so it lands in the variable and nowhere else.
	seed=$(aws_mfa iam create-virtual-mfa-device --virtual-mfa-device-name "$name" --outfile /dev/fd/3 \
		--bootstrap-method Base32StringSeed --query VirtualMFADevice.SerialNumber --output text 3>&1 >"$dir/serial")
	serial=$(cat "$dir/serial")
	case $serial in arn:*:mfa/*) ;; *) echo "release-mfa: AWS returned no device" >&2; exit 1 ;; esac
	echo "created MFA device $serial for $user"
else
	cat <<EOF

The device is made in the console, where your security-key sign-in is the MFA:
  1. Sign in to the AWS console as $user with your security key.
  2. IAM > Users > $user > Security credentials > Assign MFA device.
  3. Device name: $name   Type: Authenticator app   Next.
  4. Click "Show secret key" (not the QR code), copy it, and paste it here.
     Leave the page open: it asks for two codes afterwards.

EOF
	printf 'Secret key (not shown): '
	stty -echo 2>/dev/null || true
	IFS= read -r seed || seed=""
	stty echo 2>/dev/null || true
	echo
fi
seed=$(printf '%s' "$seed" | tr -d ' \t\r\n=' | tr a-z A-Z)
case $seed in "" | *[!A-Z2-7]*) echo "release-mfa: that is not a TOTP secret (base32)" >&2; exit 1 ;; esac

# load S: put the secret on YubiKey S (touch required for every code).
# A key whose OATH application has a password is unlocked first, and ykman remembers the
# password on this Mac (in its own keychain entry), so that adding the secret, which comes
# on standard input, and signing later ask for nothing but a touch.
load() {
	if ykman --device "$1" oath info 2>/dev/null | grep -qi 'password protection: *enabled' &&
		! ykman --device "$1" oath accounts list >/dev/null 2>&1 </dev/null; then
		echo "YubiKey $1 has an OATH password; enter it once to let this Mac remember it:"
		ykman --device "$1" oath access remember || { echo "YubiKey $1 not unlocked; skipped" >&2; return 1; }
	fi
	printf '%s\n' "$seed" | ykman --device "$1" oath accounts add --touch --force --issuer AWS "$account" >/dev/null
}

loaded=""
echo
echo "Insert the YubiKeys to load (one at a time, or several at once)."
while :; do
	for s in $(ykman list --serials 2>/dev/null); do
		case " $loaded " in *" $s "*) continue ;; esac
		if load "$s"; then
			loaded="$loaded $s"
			echo "  loaded onto YubiKey $s"
		fi
	done
	if [ -z "$loaded" ]; then
		printf 'No YubiKey loaded yet. Insert one and press Enter (or type quit): '
	else
		printf 'Loaded:%s. Insert another and press Enter, or type done: ' "$loaded"
	fi
	read -r ans || ans=quit
	case $ans in
	done) [ -n "$loaded" ] && break ;;
	quit) echo "nothing activated"; exit 1 ;;
	esac
done
seed=""

# Two consecutive codes activate the device. Any loaded key that is still in will do.
dev=$(a_key_with "$loaded") || dev=""
while [ -z "$dev" ]; do
	printf 'Insert one of the loaded YubiKeys (%s) and press Enter: ' "${loaded# }"
	read -r _ || exit 1
	dev=$(a_key_with "$loaded") || dev=""
done
echo
echo "Activating: touch YubiKey $dev when it blinks, then again about 30 s later."
# The code is for the 30-second period in which ykman was started, so the second one is
# asked for once the next period has begun, however long the first touch took.
t1=$(date +%s)
c1=$(code "$dev")
next_period "$t1"
t2=$(date +%s)
c2=$(code "$dev")
if [ $mode = cli ]; then
	with_input enable.json "{\"UserName\":\"$user\",\"SerialNumber\":\"$serial\",\"AuthenticationCode1\":\"$c1\",\"AuthenticationCode2\":\"$c2\"}" \
		aws_mfa iam enable-mfa-device
	c1="" c2=""
	enabled=yes
else
	echo "In the console, enter MFA code 1: $c1 and MFA code 2: $c2, then Add MFA."
	c1="" c2=""
	printf 'Press Enter once the console shows the device: '
	read -r _ || exit 1
	while :; do
		serial=$(aws iam list-mfa-devices --user-name "$user" \
			--query "MFADevices[?ends_with(SerialNumber, ':mfa/$name')].SerialNumber | [0]" --output text 2>/dev/null || true)
		case $serial in arn:*:mfa/*) break ;; esac
		printf 'No device named %s on %s yet. Press Enter to look again (or type quit): ' "$name" "$user"
		read -r ans || exit 1
		[ "$ans" != quit ] || exit 1
	done
	enabled=yes
fi

# The release role must take the new device's code before the old one goes.
echo
echo "Checking the new device with the release role: touch YubiKey $dev when it blinks."
next_period "$t2"
c=$(code "$dev")
with_input check.json "{\"RoleArn\":\"$role_arn\",\"RoleSessionName\":\"release-mfa-check\",\"DurationSeconds\":900,\"SerialNumber\":\"$serial\",\"TokenCode\":\"$c\"}" \
	aws sts assume-role --query AssumedRoleUser.Arn --output text >/dev/null ||
	{ c=""; echo "release-mfa: the release role refused the new device's code; the old device (if any) is kept" >&2; exit 1; }
c=""
echo "  the release role accepts $serial"

aws configure set "profile.$profile.role_arn" "$role_arn"
aws configure set "profile.$profile.source_profile" "$source_profile"
aws configure set "profile.$profile.mfa_serial" "$serial"
aws configure set "profile.$profile.region" "$region"
aws configure set "profile.$profile.duration_seconds" 1800

if [ -n "$old" ] && [ "$old" != "$serial" ] && [ $keep_old = no ]; then
	if [ $mode = cli ] &&
		aws_mfa iam deactivate-mfa-device --user-name "$user" --serial-number "$old" &&
		aws_mfa iam delete-virtual-mfa-device --serial-number "$old"; then
		echo "deactivated and deleted the old device $old"
	else
		echo
		echo "Remove the old device in the console: IAM > Users > $user > Security credentials > MFA, $old > Remove."
		while aws iam list-mfa-devices --user-name "$user" --query 'MFADevices[].SerialNumber' --output text 2>/dev/null |
			tr '\t' '\n' | grep -qx "$old"; do
			printf 'The old device is still active. Press Enter once it is removed (or type keep): '
			read -r ans || break
			[ "$ans" != keep ] || break
		done
	fi
fi

n=$(aws iam list-mfa-devices --user-name "$user" --query 'length(MFADevices)' --output text 2>/dev/null || echo "?")
cat <<EOF

Done. MFA device $serial is active on $user, on YubiKeys:${loaded}
Profile $profile is set up. Publishing is now one command, with a touch to sign:
  scripts/publish.sh vX.Y.Z
EOF
[ "$n" = 1 ] || echo "Note: $user has $n MFA devices. Each one can assume the release, operator and restore roles."
