FROM debian:13-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends iproute2 iputils-ping wireguard-tools nftables netcat-openbsd procps ca-certificates >/dev/null && rm -rf /var/lib/apt/lists/*
