# Instalarea VaultOTP pe otp.bbutech.ro (VPS + Cloudflare)

Runbook pentru instanța publică gratuită. Situația la 02.12.2026: `otp.bbutech.ro`
este deja în Cloudflare (proxy activ), dar serverul din spate răspunde cu 502.

Ordinea contează: **0 → 1 → 2 → 3 → 4**. Pașii marcați „Mac” se fac pe calculatorul
tău, cei marcați „VPS” prin SSH pe server.

## 0. Cerințe

- VPS Linux (Ubuntu 24.04 sau Debian 12), minim 1 vCPU, 1 GB RAM, 10 GB disc, IP public.
- Acces SSH cu cheie (fără parolă) pentru un utilizator cu `sudo`.
- Acces la contul Cloudflare al domeniului `bbutech.ro`.

## 1. Cheia de semnare (Mac, o singură dată)

În clona repo-ului (`git pull` întâi):

```bash
npm ci
node scripts/release-keygen.js ~/vaultotp-release.key
gh secret set MANIFEST_SIGNING_KEY --repo laurb95/vaultotp < ~/vaultotp-release.key
rm ~/vaultotp-release.key     # sau mut-o întâi pe un stick criptat
```

Trimite conținutul fișierului `release-key.json` (e cheia **publică**). Se face
commit-ul cu el, CI-ul rulează din nou, apoi se pune tag-ul `v2.0.0`. Workflow-ul
**Release** construiește, testează, semnează și publică release-ul pe GitHub.

## 2. Cloudflare (dashboard, zona bbutech.ro)

1. **DNS**: înregistrare `A` pentru `otp` → IP-ul VPS-ului (și `AAAA` dacă are IPv6),
   **Proxied** (nor portocaliu).
2. **SSL/TLS → Overview**: mod **Full (strict)**.
3. **SSL/TLS → Origin Server → Create Certificate**: RSA sau ECDSA, hostname
   `otp.bbutech.ro`, valabilitate 15 ani. Salvează *Origin Certificate* ca `cert.pem`
   și *Private Key* ca `key.pem`. Cheia privată apare o singură dată; nu o trimite
   pe chat sau pe email, o copiezi direct pe server la pasul 3.
4. **SSL/TLS → Edge Certificates**: *Always Use HTTPS* activ; *Minimum TLS* 1.2.
5. **Nimic nu are voie să modifice HTML-ul sau JavaScript-ul** (altfel aplicația
   și extensia de verificare refuză pagina, pe bună dreptate). Fie global, fie printr-o
   **Configuration Rule** pentru hostname `otp.bbutech.ro`, oprește:
   - Rocket Loader
   - Email Address Obfuscation
   - Automatic HTTPS Rewrites
   - Bot Fight Mode / JavaScript detections (injectează un script)
   - Web Analytics / Real User Monitoring cu injectare automată
   - Zaraz
6. **Caching**: implicit e corect (aplicația trimite `no-store`/`no-cache`). Nu
   adăuga reguli „Cache Everything” pentru `otp.bbutech.ro`.

## 3. Serverul (VPS)

```bash
# 3.1 pachete
sudo apt update && sudo apt install -y docker.io docker-compose-v2 git nftables
sudo usermod -aG docker "$USER" && newgrp docker

# 3.2 codul
sudo mkdir -p /opt/vaultotp && sudo chown "$USER" /opt/vaultotp
git clone https://github.com/laurb95/vaultotp.git /opt/vaultotp
cd /opt/vaultotp

# 3.3 configurarea (nu e urmărită de git)
cp .env.hosted.example .env.hosted
nano .env.hosted        # verifică domeniul și contactele; pune BEHIND_CLOUDFLARE=1

# 3.4 certificatul de origine Cloudflare (lipește conținutul de la pasul 2.3)
nano deploy/hosted/origin/cert.pem
nano deploy/hosted/origin/key.pem
chmod 600 deploy/hosted/origin/*.pem

# 3.5 firewall: 443 doar de la Cloudflare, SSH limitat ca rată
sudo cp deploy/hosted/nftables-cloudflare.conf /etc/nftables.conf
sudo nft -c -f /etc/nftables.conf && sudo systemctl enable --now nftables
sudo systemctl restart docker

# 3.6 instalarea release-ului semnat
deploy/update.sh v2.0.0 hosted
```

`update.sh` aduce tag-ul și descarcă semnătura. Construiește imaginea și **refuză**
să continue dacă codul nu e identic cu release-ul semnat. Validează configurația Caddy,
pornește serviciile, apoi verifică site-ul live. Dacă pe server nu există Node 20+,
verificarea finală se face de pe Mac (pasul 4).

Ține deschisă o a doua sesiune SSH când activezi firewall-ul, ca să poți reveni
dacă ceva nu merge. Regulile lasă portul 22 deschis.

## 4. Verificare (Mac)

```bash
node scripts/verify-instance.js https://otp.bbutech.ro --min-version 2.0.0
```

Trebuie să afișeze `OK: … signed release 2.0.0 …`. Apoi:

- instalează extensia **VaultOTP Verify** din release (`extension/README.md`) și
  deschide `https://otp.bbutech.ro`: iconița trebuie să arate ✓;
- creează un cont de test, adaugă un cod 2FA și o parolă, blochează, deblochează,
  apoi șterge contul;
- `curl -sI https://otp.bbutech.ro | grep -i content-security-policy` arată CSP-ul aplicației;
- o cerere directă la IP-ul VPS-ului (fără Cloudflare) trebuie să fie respinsă.

## 5. După instalare

- **Backup** zilnic (VPS, `crontab -e`):
  ```
  15 3 * * * cd /opt/vaultotp && docker compose -f deploy/hosted/docker-compose.yml exec -T app node --input-type=module -e "import D from 'better-sqlite3'; await new D('/data/vaultotp.db',{readonly:true}).backup('/data/backup-daily.db')"
  ```
  Copiază periodic `backup-daily.db` în afara serverului. Fișierul e criptat
  zero-knowledge, dar conține metadatele conturilor.
- **Actualizări**: `deploy/update.sh latest hosted` (vezi `docs/UPDATING.ro.md`).
- **Notificări**: pe GitHub, Watch → Custom → Releases.
- **IP-urile Cloudflare**: `deploy/hosted/cloudflare-ips.sh` le compară cu cele din
  `Caddyfile.cloudflare` și `nftables-cloudflare.conf`, verificate pe 02.12.2026.
- Politica de confidențialitate și termenii (`PRIVACY_URL`, `TERMS_URL` din
  `.env.hosted`) trebuie publicate înainte de lansarea publică.
