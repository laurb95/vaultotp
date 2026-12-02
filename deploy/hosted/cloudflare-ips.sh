#!/usr/bin/env bash
# Prints Cloudflare's current IP ranges, to compare with Caddyfile.cloudflare and
# nftables-cloudflare.conf (Cloudflare changes them rarely and announces it).
set -euo pipefail
curl -fsSL --proto '=https' https://www.cloudflare.com/ips-v4/; echo
curl -fsSL --proto '=https' https://www.cloudflare.com/ips-v6/; echo
