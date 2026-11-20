# SPDX-License-Identifier: BSD-2-Clause
# sshd for the core/sshcert login interop test (see interop.sh).
FROM debian:13-slim
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssh-server >/dev/null \
	&& rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* \
	&& useradd -m -s /bin/sh alice && passwd -d alice >/dev/null \
	&& mkdir -p /run/sshd /etc/ssh/subspace
COPY sshd_config /etc/ssh/sshd_config
# Key material is copied in with docker cp before start; sshd insists the
# host key is private to root.
CMD ["sh", "-c", "chown -R root:root /etc/ssh/subspace && chmod 600 /etc/ssh/subspace/host_ed25519 && exec /usr/sbin/sshd -D -e"]
