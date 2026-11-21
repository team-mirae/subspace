FROM debian:13-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends iproute2 iputils-ping wireguard-tools nftables conntrack netcat-openbsd procps ca-certificates jq >/dev/null && rm -rf /var/lib/apt/lists/*
