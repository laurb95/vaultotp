# Actualizarea unui server VaultOTP

[English](UPDATING.md)

GitHub este singura sursă de actualizări: fiecare versiune este un tag `vX.Y.Z` pe
[github.com/laurb95/vaultotp](https://github.com/laurb95/vaultotp), cu un **GitHub
Release** care conține manifestul de build semnat. Un server se actualizează doar la
o versiune semnată și verifică codul pe care îl construiește înainte să-l servească.

## 1. Cum afli că există o actualizare

- Pe GitHub, în repository → **Watch → Custom → Releases**. Primești email la
  fiecare versiune nouă; corecturile de securitate sunt marcate în
  [CHANGELOG.md](../CHANGELOG.md).
- Sau de pe server: `git fetch --tags && git tag -l 'v*' --sort=-v:refname | head -n1`
- Dependabot și CI semnalează pe GitHub și dependențele vulnerabile.
- Citește notele versiunii (secțiunea din CHANGELOG): spun dacă se migrează baza de
  date și dacă e ceva de făcut manual.

## 2. Actualizare (recomandat: scriptul de update)

Pe server, în clona repository-ului:

```bash
deploy/update.sh latest private    # instanța din VPN (deploy/docker-compose.yml, .env)
deploy/update.sh latest hosted     # instanța publică (deploy/hosted/…, .env.hosted)
deploy/update.sh v2.0.0 hosted     # o versiune anume
```

Ce face, oprindu-se la prima eroare (serverul care rulează e atins doar la pasul 5):

1. aduce tag-urile de pe GitHub și alege versiunea; **refuză un downgrade**
   (`ALLOW_DOWNGRADE=1` ca să forțezi, vezi revenirea mai jos);
2. trece pe tag (directorul de lucru trebuie să fie curat: setările tale sunt în
   `.env` / `.env.hosted`, care nu sunt urmărite de git);
3. descarcă `build-manifest.sig` din GitHub Release în `release/`;
4. face un backup online al bazei de date în volumul de date
   (`/data/backup-<ora UTC>.db`);
5. reconstruiește imaginea; **build-ul eșuează dacă codul obținut nu este identic,
   byte cu byte, cu versiunea semnată** (`scripts/verify-dist.js`), deci un checkout
   sau o dependență modificată nu pot ajunge în producție; apoi repornește doar
   containerul `app`;
6. verifică site-ul live cu `scripts/verify-instance.js` (semnătura, fiecare fișier
   servit, header-ele de securitate, nicio versiune mai veche decât cea instalată).

Migrările bazei de date rulează automat la pornirea versiunii noi (pe loc, într-o
tranzacție). Utilizatorii nu trebuie să facă nimic; la prima deblocare după o
actualizare care adaugă o funcție (de exemplu protecția la rollback din 2.0.0),
aplicația poate cere o dată o confirmare cu passkey.

## 3. Actualizare manuală (aceiași pași)

```bash
git fetch --tags origin
git checkout v2.0.0
curl -fsSL https://github.com/laurb95/vaultotp/releases/download/v2.0.0/build-manifest.sig -o release/build-manifest.sig
docker compose -f deploy/hosted/docker-compose.yml exec -T app node --input-type=module \
  -e "import D from 'better-sqlite3'; await new D('/data/vaultotp.db',{readonly:true}).backup('/data/backup-manual.db')"
docker compose -f deploy/hosted/docker-compose.yml build --build-arg GIT_COMMIT="$(git rev-parse HEAD)" app
docker compose -f deploy/hosted/docker-compose.yml up -d app
node scripts/verify-instance.js https://otp.bbutech.ro --min-version 2.0.0
```

`GIT_COMMIT` trebuie să fie commit-ul tag-ului: face parte din manifestul semnat.

## 4. Verificarea unei versiuni (opțional)

```bash
gh release download v2.0.0 --repo laurb95/vaultotp
gh attestation verify vaultotp-client-2.0.0.tar.gz --repo laurb95/vaultotp   # construit de workflow-ul acestui repo
sha256sum -c SHA256SUMS
```

Oricine (inclusiv utilizatorii) poate verifica oricând o instanță care rulează:
`node scripts/verify-instance.js https://otp.bbutech.ro`, sau continuu cu extensia
de browser **VaultOTP Verify** ([extension/README.md](../extension/README.md)).

## 5. Revenire la versiunea anterioară

1. Restaurează backup-ul făcut la update, dacă versiunea nouă a migrat baza de date
   (migrările merg doar înainte: o versiune mai veche refuză o schemă mai nouă):
   ```bash
   docker compose -f <fișier compose> stop app
   docker run --rm -v <proiect>_vaultotp-data:/data alpine sh -c 'cp /data/backup-<ora>.db /data/vaultotp.db && rm -f /data/vaultotp.db-wal /data/vaultotp.db-shm'
   ```
2. `ALLOW_DOWNGRADE=1 deploy/update.sh v<anterioara> <mod>`

Utilizatorii care au văzut deja versiunea nouă vor primi în aplicație avertismentul
de rollback („datele seifului nu corespund”), pentru că restaurarea unui backup este
exact un rollback. Anunță-i dinainte; ei aleg apoi „Acceptă starea curentă”.

## 6. Cheia de release

Versiunile sunt semnate cu cheia Ed25519 din `release-key.json` (keyId
`748d9fab8dba391b`). Cheia privată există doar ca secret GitHub
`MANIFEST_SIGNING_KEY` (doar scriere: nimeni nu o poate citi înapoi, nici
proprietarul). Dacă se pierde sau este expusă, generează o pereche nouă cu
`node scripts/release-keygen.js <fișier>`, setează secretul din fișier
(`gh secret set MANIFEST_SIGNING_KEY < <fișier>`), șterge fișierul, fă commit la
`release-key.json` și publică o versiune. Dacă va fi înlocuită,
noua cheie publică va fi anunțată într-un release, în `release-key.json` și într-o
versiune nouă a extensiei. O versiune semnată cu altă cheie nu este oficială.

## Pentru mentenanți: publicarea unei versiuni

1. Actualizează `version` în `package.json` și adaugă secțiunea în `CHANGELOG.md`.
2. Commit, push pe `main`, așteaptă CI verde.
3. `git tag v2.0.0 && git push origin v2.0.0`. Workflow-ul **Release** construiește,
   rulează toate testele, semnează, atestă și publică GitHub Release-ul. Eșuează dacă
   tag-ul nu corespunde cu `package.json` sau secretul nu corespunde cu `release-key.json`.
