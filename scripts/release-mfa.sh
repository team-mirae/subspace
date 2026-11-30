#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# One-time setup for signing releases from the command line with YubiKeys, so that
# `scripts/publish.sh vX.Y.Z` signs, verifies and uploads in one go.
#
# The release role can only be assumed with MFA (deploy/aws/hyperspace.yaml), and from the
# CLI the only MFA AWS accepts is a 6-digit TOTP code: passkeys and FIDO security keys work
# in the console only. This script creates one TOTP MFA device on the IAM user and loads its
# secret into the OATH application of each of your YubiKeys, with touch required, so a code
# only ever comes from a key you are touching. Then it activates the device with two codes
# and writes an AWS CLI profile (default name subspace-release) that publish.sh finds.
#
# Usage: scripts/release-mfa.sh [--replace]
#   --replace   set up a new device even though the profile already names one (to add
#               YubiKeys later: the secret isn't kept, so every key is loaded again; the old
#               device stays on the user until you remove it in IAM)
#
# The secret only ever exists in a private temporary file, handed to ykman on its standard
# input (never on a command line), and removed at the end whatever happens. It is never
# printed. Load every YubiKey you want to sign with now: it can't be loaded later.
#
# Environment: AWS_PROFILE (the profile whose user gets the device, default "default"),
# RELEASE_PROFILE_NAME (default subspace-release), RELEASE_OATH_ACCOUNT (the account name
# on the YubiKeys, default subspace-release), HYPERSPACE_STACK (default hyperspace).
set -eu
cd "$(dirname "$0")/.."
region=ap-northeast-2
stack=${HYPERSPACE_STACK:-hyperspace}
profile=${RELEASE_PROFILE_NAME:-subspace-release}
account=${RELEASE_OATH_ACCOUNT:-subspace-release}
source_profile=${AWS_PROFILE:-default}
replace=no
case ${1:-} in
"") ;;
--replace) replace=yes ;;
*) echo "usage: scripts/release-mfa.sh [--replace]" >&2; exit 2 ;;
esac

command -v ykman >/dev/null || { echo "release-mfa: needs ykman (brew install ykman)" >&2; exit 1; }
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
with every key you want, then remove the old device in IAM.
EOF
	exit 0
fi

dir=$(mktemp -d)
chmod 700 "$dir"
serial=""
enabled=no
cleanup() {
	[ -f "$dir/seed" ] && rm -P "$dir/seed" 2>/dev/null
	rm -rf "$dir"
	if [ -n "$serial" ] && [ $enabled = no ]; then
		aws iam delete-virtual-mfa-device --serial-number "$serial" >/dev/null 2>&1 &&
			echo "release-mfa: removed the unfinished MFA device $serial" >&2
	fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

name="$profile-$(date -u +%Y%m%dT%H%M%SZ)"
serial=$(aws iam create-virtual-mfa-device --virtual-mfa-device-name "$name" --outfile "$dir/seed" \
	--bootstrap-method Base32StringSeed --query VirtualMFADevice.SerialNumber --output text)
[ -s "$dir/seed" ] || { echo "release-mfa: AWS returned no secret" >&2; exit 1; }
printf '\n' >>"$dir/seed"
echo "created MFA device $serial for $user"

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
	ykman --device "$1" oath accounts add --touch --force --issuer AWS "$account" <"$dir/seed" >/dev/null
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
rm -P "$dir/seed"

# Two consecutive codes activate the device. Any loaded key that is still in will do.
dev=""
for s in $(ykman list --serials 2>/dev/null); do
	case " $loaded " in *" $s "*) dev=$s; break ;; esac
done
while [ -z "$dev" ]; do
	printf 'Insert one of the loaded YubiKeys (%s) and press Enter: ' "${loaded# }"
	read -r _ || exit 1
	for s in $(ykman list --serials 2>/dev/null); do
		case " $loaded " in *" $s "*) dev=$s; break ;; esac
	done
done
code() { ykman --device "$dev" oath accounts code --single "$account" </dev/null; }
echo
echo "Activating: touch YubiKey $dev when it blinks, then again about 30 s later."
# The code is for the 30-second period in which ykman was started, so the second one is
# asked for once the next period has begun, however long the first touch took.
t1=$(date +%s)
c1=$(code)
wait=$(((t1 / 30 + 1) * 30 + 1 - $(date +%s)))
[ "$wait" -le 0 ] || sleep "$wait"
c2=$(code)
aws iam enable-mfa-device --user-name "$user" --serial-number "$serial" \
	--authentication-code1 "$c1" --authentication-code2 "$c2"
enabled=yes

aws configure set "profile.$profile.role_arn" "$role_arn"
aws configure set "profile.$profile.source_profile" "$source_profile"
aws configure set "profile.$profile.mfa_serial" "$serial"
aws configure set "profile.$profile.region" "$region"
aws configure set "profile.$profile.duration_seconds" 1800
cat <<EOF

Done. MFA device $serial is active on $user, on YubiKeys:${loaded}
Profile $profile is set up. Publishing is now one command, with a touch to sign:
  scripts/publish.sh vX.Y.Z
EOF
[ -z "$old" ] || echo "The previous device ($old) is still on the user: remove it in IAM when you no longer need it."
