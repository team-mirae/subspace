FROM debian:13-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends iproute2 iputils-ping wireguard-tools nftables netcat-openbsd procps ca-certificates dnsutils curl openssl openssh-server openssh-client >/dev/null && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd
