FROM ubuntu:26.04
RUN apt-get update && apt-get install -y --no-install-recommends wireguard-tools iproute2 iptables nftables python3 ca-certificates && rm -rf /var/lib/apt/lists/*
COPY executor.py /opt/zvpn-executor/executor.py
COPY --chmod=0755 wireguard-start /usr/local/sbin/wireguard-start
