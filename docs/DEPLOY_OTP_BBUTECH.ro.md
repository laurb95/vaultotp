# Instalarea VaultOTP pe otp.bbutech.ro

Runbook pentru instanța publică gratuită, pe infrastructura BBU Tech:

```
utilizator ─HTTPS─► Cloudflare ─► OPNsense: Caddy (os-caddy, *.bbutech.ro, TLS) ─HTTP, LAN─► erp 10.1.1.4:5000 (VaultOTP)
```

- Pe **erp** (10.1.1.4) rulează doar aplicația, în Docker, ascultând pe `10.1.1.4:5000`.
- **Caddy rulează pe OPNsense** (pluginul os-caddy) și face TLS și reverse proxy.
  Aplicația are încredere în `X-Forwarded-For` doar când conexiunea vine de la
  IP-ul LAN al OPNsense, iar în lanț acceptă doar adresele Cloudflare
  (`TRUST_PROXY`).
- **Cloudflare** nu are voie să modifice HTML-ul sau JavaScript-ul.

Ordinea pașilor: **1 → 7**.

## 1. Cheia de semnare (o singură dată, pe erp sau pe laptop)

1. Instalează `gh` din repository-ul apt oficial GitHub, nu din snap, și autentifică-te
   cu `gh auth login`.
2. Generează cheia și pune-o ca secret pe GitHub:
   ```bash
   git clone https://github.com/laurb95/vaultotp.git ~/vaultotp-key && cd ~/vaultotp-key
   npm ci
   node scripts/release-keygen.js ~/vaultotp-release.key
   gh secret set MANIFEST_SIGNING_KEY --repo laurb95/vaultotp < ~/vaultotp-release.key
   gh secret list --repo laurb95/vaultotp
   cat release-key.json        # cheia PUBLICĂ: se trimite pentru commit
   ```
3. Pune o copie offline pe un stick criptat, apoi șterge fișierul cu `rm ~/vaultotp-release.key`.

## 2. Release-ul semnat v2.0.0

Se face commit la `release-key.json`, CI-ul trece, apoi se pune tag-ul `v2.0.0`.
Workflow-ul **Release** semnează și publică pe
https://github.com/laurb95/vaultotp/releases.

## 3. Pregătirea erp (10.1.1.4)

```bash
docker --version && docker compose version     # Docker + Compose v2
ss -ltnp | grep ':5000 ' || echo "portul 5000 e liber"
ip -4 addr | grep 10.1.1.4                      # IP-ul pe care va asculta aplicația
```

Lipsește Docker:

```bash
sudo apt install -y docker.io docker-compose-v2
sudo usermod -aG docker "$USER"
newgrp docker
```

Află **IP-ul LAN al OPNsense** în rețeaua lui erp, de obicei gateway-ul:
`ip route | grep default`. De la această adresă ajung cererile Caddy pe erp. Îl
folosești la pașii 4 și 5 (mai jos: `<IP_OPNSENSE>`).

## 4. Codul și configurarea (erp)

```bash
sudo mkdir -p /opt/otp.bbutech.ro && sudo chown "$USER" /opt/otp.bbutech.ro
git clone https://github.com/laurb95/vaultotp.git /opt/otp.bbutech.ro
cd /opt/otp.bbutech.ro
cp .env.hosted.example .env.hosted
nano .env.hosted
```

Adaugă sau verifică în `.env.hosted` (`.env.hosted` nu e urmărit de git):

```
VAULT_DOMAIN=otp.bbutech.ro
ORIGIN=https://otp.bbutech.ro
RP_ID=otp.bbutech.ro
HOST=10.1.1.4
PORT=5000
TRUST_PROXY=<IP_OPNSENSE>,173.245.48.0/20,103.21.244.0/22,103.22.200.0/22,103.31.4.0/22,141.101.64.0/18,108.162.192.0/18,190.93.240.0/20,188.114.96.0/20,197.234.240.0/22,198.41.128.0/17,162.158.0.0/15,104.16.0.0/13,104.24.0.0/14,172.64.0.0/13,131.0.72.0/22,2400:cb00::/32,2606:4700::/32,2803:f800::/32,2405:b500::/32,2405:8100::/32,2a06:98c0::/29,2c0f:f248::/32
BEHIND_CLOUDFLARE=0
```

Restul (limitele 5/20, `LEGAL_PAGES=1`, contactele) rămân ca în exemplu. Cu
`LEGAL_PAGES=1`, aplicația servește singură `/privacy` și `/terms`; ajutorul e la `/help`.
`BEHIND_CLOUDFLARE` e 0 pentru că aici Cloudflare e gestionat de Caddy-ul de pe OPNsense.
`TRUST_PROXY` conține IP-ul OPNsense și intervalele Cloudflare (verificate pe
02.12.2026). Aplicația ia IP-ul clientului doar dintr-un lanț OPNsense → Cloudflare,
indiferent dacă Caddy adaugă sau înlocuiește `X-Forwarded-For`. Un `X-Forwarded-For`
falsificat de client e ignorat.

## 5. Firewall pe erp

Portul 5000 trebuie să accepte conexiuni doar de la OPNsense:

```bash
sudo ufw status            # dacă e „inactive”, întreabă înainte de activare (nu tăia SSH-ul)
sudo ufw allow from <IP_OPNSENSE> to 10.1.1.4 port 5000 proto tcp
sudo ufw deny 5000/tcp
```

Dacă pe erp e alt firewall (nftables sau iptables), aplici aceeași regulă acolo.

## 6. Instalarea (erp)

```bash
cd /opt/otp.bbutech.ro
deploy/update.sh v2.0.0 proxied
```

Scriptul face următoarele:

1. Aduce tag-ul și descarcă semnătura.
2. Construiește imaginea și **refuză să continue** dacă codul nu e identic, byte cu
   byte, cu release-ul semnat.
3. Pornește aplicația pe `10.1.1.4:5000`.

Verificare locală:

```bash
curl -s http://10.1.1.4:5000/api/status        # pe erp, sau din OPNsense: Diagnostics → Command / shell
docker compose -f deploy/proxied/docker-compose.yml logs --tail=20 app
```

## 7. Caddy (OPNsense) și Cloudflare

**Caddy pe OPNsense** (Services → Caddy Web Server):

1. **General Settings → Advanced.** Setările globale de proxy
   (trusted_proxies și client_ip_headers) se configurează aici, din interfață:
   - *Trusted Proxies*: intervalele Cloudflare de la https://www.cloudflare.com/ips/,
     aceleași ca în `deploy/proxied/Caddyfile.snippet`. Dacă le ai deja pentru
     restul `*.bbutech.ro`, nu schimba nimic.
   - *Client IP Headers*: `Cf-Connecting-Ip`.
2. **Reverse Proxy → Domains → +**: `otp.bbutech.ro`, cu certificatul folosit
   pentru restul domeniilor.
3. **Reverse Proxy → HTTP Handlers → +**:
   - Domain `otp.bbutech.ro`
   - Upstream Domain `10.1.1.4`
   - Upstream Port `5000`
   - protocol `http://`
   - fără headere custom: Caddy trimite singur IP-ul clientului în
     `X-Forwarded-For`
4. **Save → Apply.** Dacă firewall-ul OPNsense filtrează traficul de ieșire spre LAN,
   permite OPNsense → `10.1.1.4:5000/tcp`.

**Cloudflare (zona bbutech.ro).**

1. Înregistrarea DNS `otp` trebuie să ducă la Caddy, cu proxy activ (nor portocaliu).
   Modul SSL rămâne cel folosit de restul `*.bbutech.ro`, ideal **Full (strict)**.
2. Pentru `otp.bbutech.ro` (global sau printr-o **Configuration Rule**) oprește tot ce
   rescrie pagina:
   - Rocket Loader
   - Email Address Obfuscation
   - Automatic HTTPS Rewrites
   - Bot Fight Mode / JavaScript detections: pe planul Free nu se pot opri pentru un
     singur subdomeniu; dacă rămân pornite, e în regulă (vezi pasul 8)
   - Web Analytics / RUM cu injectare automată
   - Zaraz
3. Fără reguli „Cache Everything” pentru `otp.bbutech.ro`.

## 8. Verificare

De pe orice mașină cu repo-ul și Node 20+:

```bash
node scripts/verify-instance.js https://otp.bbutech.ro --min-version 2.0.0
```

Rezultatul trebuie să fie `OK: … signed release …`, urmat de nota
`ignored 1 Cloudflare JavaScript Detections snippet(s)`. E normal pe planul Free al
Cloudflare: Bot Fight Mode adaugă un script inline pe care CSP-ul îl blochează, iar
verificarea (de la 2.0.1) îl ignoră doar pe acela. Apoi:

- Instalează extensia **VaultOTP Verify** (`extension/README.md`). Pe
  `https://otp.bbutech.ro` iconița trebuie să arate ✓.
- Creează un cont de test, adaugă un cod și o parolă, blochează, deblochează, apoi
  șterge contul.
- În Setări → Activitate, IP-ul afișat trebuie să fie IP-ul tău public. Dacă vezi IP-ul
  Caddy sau unul Cloudflare, `TRUST_PROXY` sau setările din Caddy nu sunt corecte, iar
  limitele per IP nu funcționează.

Decizie a proprietarului (02.12.2026): pe erp nu se folosește firewall local (ufw/nftables)
pentru portul 5000. Rețeaua e protejată la nivel de OPNsense. Consecință acceptată: orice
mașină din LAN poate ajunge direct la `10.1.1.4:5000` prin HTTP. Datele rămân criptate,
iar IP-ul clientului e acceptat doar de la `10.1.1.1`.

## 9. După instalare

- **Backup zilnic, păstrat 7 zile** (erp, `crontab -e`), conform politicii de
  confidențialitate: un fișier pe zi a săptămânii (`backup-day1.db` … `backup-day7.db`),
  fiecare suprascris după 7 zile:
  ```
  15 3 * * * cd /opt/otp.bbutech.ro && docker compose -f deploy/proxied/docker-compose.yml exec -T app node --input-type=module -e "import D from 'better-sqlite3'; await new D('/data/vaultotp.db',{readonly:true}).backup('/data/backup-day$(date +\%u).db')"
  ```
  Backup-urile făcute de `update.sh` se șterg automat după 7 zile. Dacă le copiezi în
  afara erp, păstrează-le tot maximum 7 zile.
- **Actualizări**: `deploy/update.sh latest proxied` (`docs/UPDATING.ro.md`).
- Politica de confidențialitate și termenii (`PRIVACY_URL`, `TERMS_URL`) trebuie
  publicate înainte de lansare.

## Alternativă: VPS separat, direct în spatele Cloudflare

Dacă mai târziu instanța se mută pe un VPS cu Caddy propriu, se folosesc
`deploy/hosted/` cu `BEHIND_CLOUDFLARE=1`, `Caddyfile.cloudflare` (Origin Certificate,
`CF-Connecting-IP` acceptat doar de la Cloudflare), `nftables-cloudflare.conf` și
`deploy/update.sh latest hosted`.
