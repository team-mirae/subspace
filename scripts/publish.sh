#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Publish a client release for `subspace update` (spec §8):
#   1. build (scripts/release.sh), 2. write the manifest,
#   3. sign it with both KMS release keys (Ed25519 + ML-DSA-65; needs AWS
#      credentials allowed to kms:Sign them), 4. verify locally,
#   5. upload to the coordinator over EC2 Instance Connect and publish
#      (hyperspace re-verifies everything before offering it to nodes).
# Usage: scripts/publish.sh vX.Y.Z [--no-upload]
set -eu
cd "$(dirname "$0")/.."
version=${1:?usage: scripts/publish.sh vX.Y.Z [--no-upload]}
upload=${2:-}
region=ap-northeast-2
instance=${HYPERSPACE_INSTANCE:-i-0123456789abcdef0}

[ -z "$(git status --porcelain -- core client server)" ] || { echo "uncommitted changes in core/client/server; commit first"; exit 1; }

scripts/release.sh "$version" >/dev/null
out=dist/release/$version
rm -rf "$out" && mkdir -p "$out"
for d in dist/*_*/; do
	plat=$(basename "$d" | tr _ -)
	[ -f "$d/subspace" ] || continue
	mkdir -p "$out/$plat" && cp "$d/subspace" "$out/$plat/subspace"
done
go run ./scripts/releasetool manifest "$version" "$out"

sign() { # key-alias algorithm out
	aws kms sign --region $region --key-id "alias/$1" --message "fileb://$out/manifest.json" \
		--message-type RAW --signing-algorithm "$2" --query Signature --output text | base64 -d > "$out/$3"
}
sign subspace-release-ed25519 ED25519_SHA_512 manifest.sig.ed25519
sign subspace-release-mldsa65 ML_DSA_SHAKE_256 manifest.sig.mldsa65
go run ./scripts/releasetool verify "$out"

[ "$upload" = --no-upload ] && { echo "signed release in $out (not uploaded)"; exit 0; }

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
