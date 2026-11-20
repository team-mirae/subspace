# subspace node in a container (userspace datapath on /dev/net/tun).
# Run with: --cap-add NET_ADMIN --device /dev/net/tun -p 41820-41821:41820-41821/udp
#           -v subspace-state:/var/lib/subspace
FROM debian:13-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends ca-certificates iproute2 iputils-ping \
      curl dnsutils openssh-server netcat-openbsd >/dev/null && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd
COPY subspace /usr/local/bin/subspace
VOLUME /var/lib/subspace
EXPOSE 41820/udp 41821/udp
ENTRYPOINT ["/usr/local/bin/subspace"]
CMD ["daemon", "-userspace"]
