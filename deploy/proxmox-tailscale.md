# Proxmox Home Lab + Tailscale Deployment Guide

This guide deploys the **FreeLay Private Admin & Bitwarden Server** inside an unprivileged Proxmox LXC container so it is reachable **only over your Tailnet** (`https://freelay.<your-tailnet>.ts.net`) with **Tailscale identity + WebAuthn Passkeys**, while the Cloudflare Worker handles only inbound/outbound email, bounce queues, and RFC 8058 1-click unsubscribe links.

## 1. Apply the D1 Passkeys Migration & Redeploy the Headless Worker

From your workstation:

```bash
npx wrangler d1 migrations apply freelay-db --remote
npm run deploy
```

> The public Worker no longer serves `/`, `/login`, `/api/manage/*`, or Bitwarden routes. You can also remove `ADMIN_API_KEY` and `BITWARDEN_API_KEY` from the Worker secrets if desired, keeping only `HMAC_SECRET` (for `/api/unsubscribe/:token`).

## 2. Create a Scoped Cloudflare D1 API Token

In the Cloudflare Dashboard -> **My Profile -> API Tokens -> Create Custom Token**:
- **Permissions:** `Account` -> `D1` -> `Edit`
- **Account Resources:** Include only your Cloudflare account
- Copy the token for `CLOUDFLARE_D1_API_TOKEN` in `/etc/freelay/admin.env`.

## 3. Provision a Proxmox LXC Container

Create a lightweight Debian 12 / Ubuntu 24.04 unprivileged LXC (512 MB RAM, 1 vCPU, 4 GB disk) and enable `/dev/net/tun` for Tailscale in `/etc/pve/lxc/<VMID>.conf`:

```text
lxc.cgroup2.devices.allow: c 10:200 rwm
lxc.mount.entry: /dev/net/tun dev/net/tun none bind,create=file
```

Inside the LXC:

```bash
# Install Node.js 24 and Tailscale
curl -fsSL https://deb.nodesource.com/setup_24.x | bash -
apt-get install -y nodejs git curl
curl -fsSL https://tailscale.com/install.sh | sh

# Join your Tailnet (name this node e.g. `freelay`)
tailscale up --hostname=freelay
```

## 4. Install FreeLay Admin Service

```bash
useradd --system --home /opt/freelay --shell /usr/sbin/nologin freelay
git clone https://github.com/dubiza/freelay.git /opt/freelay
cd /opt/freelay && npm ci --omit=dev
chown -R freelay:freelay /opt/freelay

mkdir -p /etc/freelay
cp /opt/freelay/.env.admin.example /etc/freelay/admin.env
chmod 600 /etc/freelay/admin.env
chown freelay:freelay /etc/freelay/admin.env
# Edit /etc/freelay/admin.env with your D1 credentials, Tailscale login, and .ts.net hostname

cp /opt/freelay/deploy/freelay-admin.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now freelay-admin
```

## 5. Expose Privately via `tailscale serve`

```bash
tailscale serve --bg http://127.0.0.1:8787
tailscale serve status
```

1. Open `https://freelay.<your-tailnet>.ts.net` from a device on your Tailnet.
2. Complete **First-Time Passkey Setup** with Touch ID, Face ID, or a hardware security key.
3. Point Bitwarden's Custom Alias server URL to `https://freelay.<your-tailnet>.ts.net` with your `BITWARDEN_API_KEY`.
