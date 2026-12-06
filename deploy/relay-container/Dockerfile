# subspace relay in a container (docs/relay.md), e.g. the Cafe24 box.
#
# Build (from a release: dist/linux_<arch>/relay, static, CGO_ENABLED=0):
#   cp dist/linux_amd64/relay deploy/relay-container/ && docker build -t subspace-relay deploy/relay-container
#
# Enroll once (prints the approval link and code), then serve:
#   docker run --rm -it -v relay-state:/var/lib/relay subspace-relay \
#       enroll --server https://CONTROL_HOST --name cafe24
#   docker run -d --name relay --restart unless-stopped --network host \
#       -v relay-state:/var/lib/relay -e RELAY_DAILY_CAP=1GB subspace-relay
#   docker exec relay relay status
#
# --network host: the relay must see nodes' real source addresses (endpoint
# discovery echoes them back) and keep UDP mappings stable; Docker's NAT
# would rewrite both. No capabilities are needed: the TLS port defaults to
# 8443 here so the unprivileged user can bind it. To serve TLS on 443, either
# set RELAY_TLS=:443 and add --cap-add NET_BIND_SERVICE, or redirect 443 to
# 8443 on the host. Register the port you use with
# `hyperspace relay set NAME --endpoint tls:HOST:PORT`.
#
# Once no node older than v0.5.8 is left, add -e RELAY_REQUIRE_BIND_CHECK=true:
# the relay then delivers over UDP only to addresses a node has confirmed it
# receives at (older nodes can't, and would be served over TLS only).
# Likewise -e RELAY_REFUSE_ANY_RELAY_TICKETS=true: the relay then refuses the
# ticket bundle that names no relay, which only clients before v0.5.8 use.
FROM debian:13-slim
# The relay runs with --network host, so pick a uid no host account uses (990 is `nginx` on some
# el8 hosts): docker build --build-arg RELAY_UID=64990 ...
ARG RELAY_UID=990
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends ca-certificates >/dev/null \
      && rm -rf /var/lib/apt/lists/* \
      && useradd --system --uid ${RELAY_UID} --home-dir /var/lib/relay --shell /usr/sbin/nologin relay \
      && install -d -o relay -g relay -m 0700 /var/lib/relay
COPY relay /usr/local/bin/relay
USER relay
ENV RELAY_STATE=/var/lib/relay \
    RELAY_UDP=:41900 \
    RELAY_TLS=:8443 \
    RELAY_DAILY_CAP=1GB \
    RELAY_DAY_UTC_OFFSET=+09:00
VOLUME /var/lib/relay
EXPOSE 41900/udp 8443/tcp
ENTRYPOINT ["/usr/local/bin/relay"]
CMD ["serve"]
