#!/usr/bin/env sh
# KòbòGuard Network-Level Egress Firewall (`scripts/egress-firewall.sh`)
# Defense-in-depth backing for `lib/securityGuardrails.ts` (`OUTBOUND_SSRF_BLOCKLIST`):
# Enforces kernel-level `DOCKER-USER` (IPv4 & IPv6) egress blocks from the `koboguard-net`
# bridge interface so container processes can NEVER reach cloud metadata (`169.254.169.254`,
# `100.100.100.200`), RFC 1918 LANs, link-local, or loopback even if application code had a bug.
#
# Run as root on the Docker Linux host before exposing traffic:
#   sudo sh scripts/egress-firewall.sh [docker-bridge-iface]

set -eu

BR_IFACE="${1:-br-koboguard}"

echo "==> Applying KòbòGuard DOCKER-USER SSRF & IMDS egress deny rules on ${BR_IFACE}..."

# Allow established return traffic on public 80/443/53
iptables -C DOCKER-USER -i "${BR_IFACE}" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || \
  iptables -I DOCKER-USER 1 -i "${BR_IFACE}" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT

# Deny Cloud Metadata (AWS/GCP/Azure 169.254.169.254 & CGNAT/Alibaba 100.64.0.0/10), Loopback & RFC 1918
for CIDR in \
  127.0.0.0/8 \
  10.0.0.0/8 \
  172.16.0.0/12 \
  192.168.0.0/16 \
  169.254.0.0/16 \
  100.64.0.0/10 \
  198.51.100.0/24 \
  203.0.113.0/24 \
  224.0.0.0/4; do
  iptables -C DOCKER-USER -i "${BR_IFACE}" -d "${CIDR}" -j REJECT 2>/dev/null || \
    iptables -A DOCKER-USER -i "${BR_IFACE}" -d "${CIDR}" -j REJECT
done

# IPv6 ULA, Link-Local, Loopback, Documentation & Local NAT64 (64:ff9b:1::/48)
if command -v ip6tables >/dev/null 2>&1; then
  for CIDR6 in \
    ::1/128 \
    fc00::/7 \
    fe80::/10 \
    ff00::/8 \
    64:ff9b:1::/48 \
    2001:db8::/32; do
    ip6tables -C DOCKER-USER -i "${BR_IFACE}" -d "${CIDR6}" -j REJECT 2>/dev/null || \
      ip6tables -A DOCKER-USER -i "${BR_IFACE}" -d "${CIDR6}" -j REJECT
  done
fi

echo "==> Egress deny rules active."
