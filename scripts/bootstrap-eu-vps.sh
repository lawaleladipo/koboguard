#!/usr/bin/env bash
# ============================================================================
# KòbòGuard - 2 GB EU Ubuntu 24.04 VPS + Cloudflare Tunnel Bootstrap
# ============================================================================
# Automates docs/deploy.md ("Shape: one container on one VM"):
#   1. Ensures 2 GB swapfile headroom on 2 GB RAM VMs (prevents OCR burst OOMs)
#   2. Locks inbound firewall with UFW (only OpenSSH allowed; port 3005 stays 127.0.0.1)
#   3. Installs official Docker Engine + Compose v2 + official `cloudflared`
#   4. Validates `.env.local` against `lib/productionConfig.ts` boot gates
#   5. Pulls & starts `koboguard-ai` (`docker compose pull && docker compose up -d`)
#   6. Enforces & persists `scripts/egress-firewall.sh br-koboguard` across reboots
#   7. Starts Cloudflare HTTPS Quick Tunnel (`*.trycloudflare.com`) by default,
#      or permanent Named Tunnel (`koboguard-vm-origin`) when CLOUDFLARE_TUNNEL_USE_NAMED=true
#
# Usage on fresh Ubuntu 22.04 / 24.04 LTS (x86_64) VPS:
#   sudo bash scripts/bootstrap-eu-vps.sh
# ============================================================================

set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: Please run as root: sudo bash scripts/bootstrap-eu-vps.sh" >&2
  exit 1
fi

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${APP_DIR}/.env.local"

echo "==> [1/7] Checking swap headroom for 2 GB RAM VM..."
if [ "$(swapon --show | wc -l)" -eq 0 ] && [ ! -f /swapfile ]; then
  fallocate -l 2G /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=2048 status=none
  chmod 600 /swapfile
  mkswap /swapfile >/dev/null
  swapon /swapfile
  if ! grep -q '^/swapfile ' /etc/fstab; then
    echo '/swapfile none swap sw 0 0' >> /etc/fstab
  fi
  echo "    Created and enabled 2 GB /swapfile."
else
  echo "    Swap already active."
fi

echo "==> [2/7] Locking VM inbound firewall with UFW (OpenSSH only)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ca-certificates curl gnupg ufw iptables lsb-release >/dev/null
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw allow OpenSSH >/dev/null
ufw --force enable >/dev/null
echo "    UFW active (inbound locked to OpenSSH; app binds 127.0.0.1:3005 only)."

echo "==> [3/7] Ensuring Docker Engine, Compose v2, and cloudflared are installed..."
if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  install -m 0755 -d /etc/apt/keyrings
  DISTRO_ID="$(. /etc/os-release && echo "${ID}")"
  if [ "${DISTRO_ID}" != "debian" ]; then DISTRO_ID="ubuntu"; fi
  curl -fsSL "https://download.docker.com/linux/${DISTRO_ID}/gpg" | gpg --dearmor --yes -o /etc/apt/keyrings/docker.gpg
  chmod a+r /etc/apt/keyrings/docker.gpg
  ARCH="$(dpkg --print-architecture)"
  CODENAME="$(. /etc/os-release && echo "${VERSION_CODENAME}")"
  echo "deb [arch=${ARCH} signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/${DISTRO_ID} ${CODENAME} stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update -qq
  apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin >/dev/null
  systemctl enable --now docker >/dev/null
  echo "    Installed Docker Engine + Compose plugin."
else
  echo "    Docker + Compose plugin already installed."
fi

if ! command -v cloudflared >/dev/null 2>&1; then
  mkdir -p --mode=0755 /usr/share/keyrings
  curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg -o /usr/share/keyrings/cloudflare-main.gpg
  echo "deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main" \
    > /etc/apt/sources.list.d/cloudflared.list
  apt-get update -qq
  apt-get install -y -qq cloudflared >/dev/null
  echo "    Installed official cloudflared."
else
  echo "    cloudflared already installed."
fi

echo "==> [4/7] Validating ${ENV_FILE} for production boot gates..."
if [ ! -f "${ENV_FILE}" ]; then
  echo "ERROR: ${ENV_FILE} not found." >&2
  echo "Copy your configured .env.local from your Mac to ${ENV_FILE} (chmod 600 ${ENV_FILE}), then re-run." >&2
  exit 1
fi
chmod 600 "${ENV_FILE}"

# Origin is locked (UFW + 127.0.0.1:3005 + Cloudflare Tunnel), so enable spoof-safe CF-Connecting-IP trust
upsert_env() {
  local key="$1"
  local val="$2"
  if grep -q "^${key}=" "${ENV_FILE}"; then
    sed -i "s|^${key}=.*|${key}=\"${val}\"|" "${ENV_FILE}"
  else
    printf '\n%s="%s"\n' "${key}" "${val}" >> "${ENV_FILE}"
  fi
}

upsert_env "KOBOGUARD_TRUST_CF_HEADER" "true"
upsert_env "KOBOGUARD_CF_ORIGIN_LOCKED" "true"

get_env_val() {
  local key="$1"
  grep -E "^${key}=" "${ENV_FILE}" | tail -n 1 | cut -d= -f2- | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'$//" || true
}

MISSING_KEYS=()
for REQ_KEY in \
  UPSTASH_REDIS_REST_URL \
  UPSTASH_REDIS_REST_TOKEN \
  SUPABASE_URL \
  SUPABASE_SERVICE_ROLE_KEY \
  NEXT_PUBLIC_TURNSTILE_SITE_KEY \
  TURNSTILE_SECRET_KEY \
  NEXT_PUBLIC_KOBOGUARD_CONTROLLER_NAME \
  NEXT_PUBLIC_KOBOGUARD_PRIVACY_EMAIL; do
  if [ -z "$(get_env_val "${REQ_KEY}")" ]; then
    MISSING_KEYS+=("${REQ_KEY}")
  fi
done

if [ "${#MISSING_KEYS[@]}" -gt 0 ]; then
  echo "ERROR: Production boot gate (lib/productionConfig.ts) requires these empty/missing keys in ${ENV_FILE}:" >&2
  for MK in "${MISSING_KEYS[@]}"; do
    echo "  - ${MK}" >&2
  done
  exit 1
fi

echo "==> [5/7] Pulling (or building for native arch) and starting single KòbòGuard container..."
cd "${APP_DIR}"
export NEXT_PUBLIC_TURNSTILE_SITE_KEY="$(get_env_val NEXT_PUBLIC_TURNSTILE_SITE_KEY)"
export NEXT_PUBLIC_KOBOGUARD_CONTROLLER_NAME="$(get_env_val NEXT_PUBLIC_KOBOGUARD_CONTROLLER_NAME)"
export NEXT_PUBLIC_KOBOGUARD_CONTROLLER_ADDRESS="$(get_env_val NEXT_PUBLIC_KOBOGUARD_CONTROLLER_ADDRESS)"
export NEXT_PUBLIC_KOBOGUARD_PRIVACY_EMAIL="$(get_env_val NEXT_PUBLIC_KOBOGUARD_PRIVACY_EMAIL)"
export NEXT_PUBLIC_KOBOGUARD_DPO_CONTACT="$(get_env_val NEXT_PUBLIC_KOBOGUARD_DPO_CONTACT)"

export KOBOGUARD_IMAGE="${KOBOGUARD_IMAGE:-$(get_env_val KOBOGUARD_IMAGE)}"
export KOBOGUARD_IMAGE="${KOBOGUARD_IMAGE:-ghcr.io/lawaleladipo/koboguard}"
export KOBOGUARD_IMAGE_TAG="${KOBOGUARD_IMAGE_TAG:-$(get_env_val KOBOGUARD_IMAGE_TAG)}"
export KOBOGUARD_IMAGE_TAG="${KOBOGUARD_IMAGE_TAG:-main}"

HOST_ARCH="$(dpkg --print-architecture)"
echo "    Target image: ${KOBOGUARD_IMAGE}:${KOBOGUARD_IMAGE_TAG} (linux/${HOST_ARCH})"
if docker pull --platform "linux/${HOST_ARCH}" "${KOBOGUARD_IMAGE}:${KOBOGUARD_IMAGE_TAG}" 2>/dev/null; then
  docker compose up -d
else
  echo "    No prebuilt linux/${HOST_ARCH} manifest in registry; building hardened image locally..."
  export KOBOGUARD_IMAGE="koboguard-ai"
  export KOBOGUARD_IMAGE_TAG="local"
  DOCKER_BUILDKIT=1 docker compose up -d --build
fi

echo "==> [6/7] Applying & persisting DOCKER-USER SSRF/IMDS egress firewall on br-koboguard..."
sh "${APP_DIR}/scripts/egress-firewall.sh" br-koboguard

cat >/etc/systemd/system/koboguard-egress-firewall.service <<EOF
[Unit]
Description=KoboGuard DOCKER-USER SSRF and Cloud Metadata Egress Firewall
After=docker.service network-online.target
Requires=docker.service

[Service]
Type=oneshot
ExecStart=/bin/sh ${APP_DIR}/scripts/egress-firewall.sh br-koboguard
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable koboguard-egress-firewall.service >/dev/null

echo "    Waiting for http://127.0.0.1:3005/api/ready..."
READY_OK=0
for _ in $(seq 1 20); do
  if curl -fsS http://127.0.0.1:3005/api/ready >/dev/null 2>&1; then
    READY_OK=1
    break
  fi
  sleep 2
done

if [ "${READY_OK}" -ne 1 ]; then
  echo "ERROR: Container did not pass /api/ready within 40s. Recent logs:" >&2
  docker compose logs --tail=50 koboguard
  exit 1
fi
echo "    Local readiness passed: $(curl -fsS http://127.0.0.1:3005/api/ready)"

echo "==> [7/7] Configuring Cloudflare HTTPS Tunnel -> http://127.0.0.1:3005..."
USE_NAMED="$(get_env_val CLOUDFLARE_TUNNEL_USE_NAMED)"
CF_TOKEN="$(get_env_val CLOUDFLARE_TUNNEL_TOKEN)"

if [ "${USE_NAMED}" = "true" ] && [ -n "${CF_TOKEN}" ]; then
  systemctl disable --now cloudflared-quick.service >/dev/null 2>&1 || true
  cloudflared service install "${CF_TOKEN}" >/dev/null 2>&1 || true
  systemctl enable --now cloudflared >/dev/null
  echo ""
  echo "============================================================================"
  echo "KòbòGuard is LIVE behind Cloudflare Named Tunnel (koboguard-vm-origin)."
  echo "Verify once DNS route is bound: curl -fsS https://<your-domain>/api/ready"
  echo "============================================================================"
else
  cat >/etc/systemd/system/cloudflared-quick.service <<'EOF'
[Unit]
Description=KoboGuard Cloudflare Quick HTTPS Tunnel (trycloudflare.com)
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
Environment="SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"
ExecStart=/usr/bin/cloudflared tunnel --no-autoupdate --protocol http2 --edge-ip-version 4 --url http://127.0.0.1:3005
Restart=always
RestartSec=65

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now cloudflared-quick.service >/dev/null
  systemctl restart cloudflared-quick.service

  QUICK_URL=""
  for _ in $(seq 1 20); do
    QUICK_URL="$(journalctl -u cloudflared-quick.service -n 40 --no-pager 2>/dev/null | grep -Eo 'https://[a-z0-9-]+\.trycloudflare\.com' | tail -n 1 || true)"
    if [ -n "${QUICK_URL}" ]; then
      break
    fi
    sleep 1
  done

  echo ""
  echo "============================================================================"
  echo "KòbòGuard 2 GB EU VPS + Cloudflare Quick Tunnel is UP!"
  if [ -n "${QUICK_URL}" ]; then
    echo "  Live HTTPS URL : ${QUICK_URL}"
    echo "  Readiness URL  : ${QUICK_URL}/api/ready"
    echo ""
    echo "NEXT STEP: Copy ${QUICK_URL} and paste it in Antigravity chat so we"
    echo "whitelist its hostname on Cloudflare Turnstile widget 0x4AAAAAAGb92KvCTmD8aI7s"
    echo "and verify your external /api/ready uptime check."
  else
    echo "  Run: journalctl -u cloudflared-quick.service -n 30 --no-pager"
    echo "  to view the generated https://<slug>.trycloudflare.com URL."
  fi
  echo "============================================================================"
fi
