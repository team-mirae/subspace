#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Publish a client release for `subspace update` (spec §8):
#   1. build (scripts/release.sh), 2. write the manifest,
#   3. sign it with both KMS release keys (Ed25519 + ML-DSA-65) as the MFA-gated
#      release role, 4. verify locally,
#   5. upload to the coordinator over EC2 Instance Connect and publish
#      (hyperspace re-verifies everything before offering it to nodes).
#
# Usage: scripts/publish.sh vX.Y.Z [--no-upload | --manifest-only | --signed]
#   --no-upload      build, sign and verify; leave the release in dist/release/vX.Y.Z
#   --manifest-only  build and write the manifest, then print how to sign it in the
#                    console (for operators whose only MFA is a security key or passkey)
#   --signed         don't build: verify dist/release/vX.Y.Z as signed that way, upload it
#
# Who signs. The release keys let only the stack's ReleaseRole sign, and that role can only
# be assumed with MFA (deploy/aws/hyperspace.yaml). The script picks, in this order:
#   RELEASE_PROFILE=name   an AWS CLI profile that assumes the role with mfa_serial; the
#                          CLI asks for the code itself and caches the session.
#   the current session    the script assumes the role with it. This works only when the
#                          session is MFA-authenticated; `aws login` sessions are not.
#   the current identity   only when the stack has no ReleaseRoleArn output yet (a stack
#                          from before the release role): it signs directly, as before.
# The script never asks for, prints or stores a credential or an MFA code. Uploading
# always uses the current session, which the release role can't do.
#
# Clients built elsewhere from the interface contract join the same manifest:
#   EXTRA_BINARIES="windows-amd64=/path/to/subspace.exe"   (space-separated <os>-<arch>=<file>
#                          entries; no spaces in paths). Each is stored as <os>-<arch>/subspace,
#                          the name nodes ask for. A platform this repo builds can't be replaced.
# Re-publishing a version (to add such a binary) replaces its manifest on the coordinator;
# nodes already on that version don't install it again.
#
# Environment: RELEASE_PROFILE, RELEASE_ROLE_ARN (skips the stack lookup),
# HYPERSPACE_STACK (default hyperspace), HYPERSPACE_INSTANCE, EXTRA_BINARIES.
set -eu
cd "$(dirname "$0")/.."
usage="usage: scripts/publish.sh vX.Y.Z [--no-upload | --manifest-only | --signed]"
version=${1:?$usage}
mode=${2:-}
case $mode in "" | --no-upload | --manifest-only | --signed) ;; *) echo "$usage" >&2; exit 2 ;; esac
region=ap-northeast-2
instance=${HYPERSPACE_INSTANCE:-i-02554f910b7fd4bf2}
stack=${HYPERSPACE_STACK:-hyperspace}
out=dist/release/$version

# sign_args KEY-ALIAS ALGORITHM MANIFEST: the `aws kms sign` arguments, one per line.
sign_args() {
	printf '%s\n' kms sign --region "$region" --key-id "alias/$1" --message "fileb://$3" \
		--message-type RAW --signing-algorithm "$2" --query Signature --output text
}

role_arn=""
find_role() {
	role_arn=${RELEASE_ROLE_ARN:-$(aws cloudformation describe-stacks --region "$region" --stack-name "$stack" \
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

# How to sign: profile, role (credentials in k/s/t, never exported) or direct.
signer=direct k="" s="" t=""
pick_signer() {
	if [ -n "${RELEASE_PROFILE:-}" ]; then
		signer=profile
		# Ask for the MFA code now instead of after the build.
		who=$(aws sts get-caller-identity --profile "$RELEASE_PROFILE" --query Arn --output text) ||
			{ echo "publish: no credentials from RELEASE_PROFILE=$RELEASE_PROFILE" >&2; exit 1; }
		echo "signing as $who"
		return
	fi
	find_role
	if [ -z "$role_arn" ]; then
		echo "note: stack $stack has no ReleaseRoleArn output; signing with the current credentials"
		return
	fi
	errf=$(mktemp)
	if creds=$(aws sts assume-role --role-arn "$role_arn" --duration-seconds 1800 \
		--role-session-name "publish-$(printf %s "$version" | tr -c 'A-Za-z0-9.-' _)" \
		--query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text 2>"$errf"); then
		rm -f "$errf"
		set -- $creds
		k=$1 s=$2 t=$3 signer=role
		echo "signing as $role_arn"
		return
	fi
	err=$(tr '\n' ' ' <"$errf")
	rm -f "$errf"
	mfa_help "$err"
	exit 1
}

sign() { # key-alias algorithm out
	f=$out/$3
	set -- $(sign_args "$1" "$2" "$out/manifest.json")
	case $signer in
	profile) sig=$(aws --profile "$RELEASE_PROFILE" "$@") ;;
	role) sig=$(AWS_ACCESS_KEY_ID=$k AWS_SECRET_ACCESS_KEY=$s AWS_SESSION_TOKEN=$t aws "$@") ;;
	*) sig=$(aws "$@") ;;
	esac || {
		echo "publish: signing failed (above). If the key policy refused it, the stack now requires the release role: see the header of this script." >&2
		exit 1
	}
	printf %s "$sig" | base64 -d >"$f"
}

if [ "$mode" = --signed ]; then
	for f in manifest.json manifest.sig.ed25519 manifest.sig.mldsa65; do
		[ -s "$out/$f" ] || { echo "publish: $out/$f is missing; run --manifest-only first and sign the manifest" >&2; exit 1; }
	done
else
	[ -z "$(git status --porcelain -- core client server)" ] || { echo "uncommitted changes in core/client/server; commit first"; exit 1; }
	[ "$mode" = --manifest-only ] || pick_signer

	scripts/release.sh "$version" >/dev/null
	rm -rf "$out" && mkdir -p "$out"
	for d in dist/*_*/; do
		plat=$(basename "$d" | tr _ -)
		[ -f "$d/subspace" ] || continue
		mkdir -p "$out/$plat" && cp "$d/subspace" "$out/$plat/subspace"
	done
	for e in ${EXTRA_BINARIES:-}; do
		plat=${e%%=*} src=${e#*=}
		case $plat in
		*[!a-z0-9-]* | -* | *- | *-*-*) plat="" ;;
		*-*) ;;
		*) plat="" ;;
		esac
		[ -n "$plat" ] && [ "$src" != "$e" ] || { echo "publish: EXTRA_BINARIES entry '$e' is not <os>-<arch>=<file>" >&2; exit 2; }
		[ -f "$src" ] || { echo "publish: $src: no such file" >&2; exit 1; }
		[ ! -e "$out/$plat" ] || { echo "publish: $plat is built from this repository; not replacing it with $src" >&2; exit 1; }
		mkdir -p "$out/$plat" && cp "$src" "$out/$plat/subspace"
		echo "added $plat from $src"
	done
	go run ./scripts/releasetool manifest "$version" "$out"
fi

if [ "$mode" = --manifest-only ]; then
	find_role
	where="the stack's ReleaseRoleArn output"
	if [ -n "$role_arn" ]; then
		acct=$(printf %s "$role_arn" | cut -d: -f5)
		where="https://signin.aws.amazon.com/switchrole?account=$acct&roleName=${role_arn##*/}"
	fi
	cat <<EOF
manifest written: $out/manifest.json

Sign it in the console as the release role:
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
	sign subspace-release-ed25519 ED25519_SHA_512 manifest.sig.ed25519
	sign subspace-release-mldsa65 ML_DSA_SHAKE_256 manifest.sig.mldsa65
fi
go run ./scripts/releasetool verify "$out"

[ "$mode" = --no-upload ] && { echo "signed release in $out (not uploaded)"; exit 0; }

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
ssh-keygen -q -t ed25519 -N '' -f "$work/k"
COPYFILE_DISABLE=1 tar --no-xattrs -C dist/release -czf "$work/release.tgz" "$version"
aws ec2-instance-connect send-ssh-public-key --region $region --instance-id "$instance" \
	--instance-os-user ec2-user --ssh-public-key "file://$work/k.pub" --output text >/dev/null
proxy="aws ec2-instance-connect open-tunnel --region $region --instance-id $instance"
opts="-i $work/k -o IdentitiesOnly=yes -o UserKnownHostsFile=$work/kh -o StrictHostKeyChecking=accept-new"
scp $opts -o ProxyCommand="$proxy" "$work/release.tgz" ec2-user@"$instance":/tmp/subspace-release.tgz
ssh $opts -o ProxyCommand="$proxy" ec2-user@"$instance" "set -e
sudo install -d -o hyperspace -g hyperspace -m 0750 /var/lib/hyperspace/incoming
sudo rm -rf /var/lib/hyperspace/incoming/$version
sudo tar -xzf /tmp/subspace-release.tgz -C /var/lib/hyperspace/incoming
sudo chown -R hyperspace:hyperspace /var/lib/hyperspace/incoming/$version
rm -f /tmp/subspace-release.tgz
sudo hyperspace release publish /var/lib/hyperspace/incoming/$version
sudo rm -rf /var/lib/hyperspace/incoming/$version
sudo hyperspace release list"
