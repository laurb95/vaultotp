# Ghid de utilizare VaultOTP

[English](USER_GUIDE.md) · Același conținut e disponibil în aplicație, la **Ajutor**
(și înainte de autentificare). Ghidul descrie ce face aplicația astăzi.

- [Cum funcționează](#cum-funcționează)
- [Managerul de parole](#managerul-de-parole)
- [Cerințe pentru parola master](#cerințe-pentru-parola-master)
- [Conectarea unui dispozitiv nou](#conectarea-unui-dispozitiv-nou)
- [Am uitat parola master](#am-uitat-parola-master)
- [Cheia de urgență](#cheia-de-urgență)
- [Confirmări cu passkey](#confirmări-cu-passkey)
- [Generatorul de parole](#generatorul-de-parole)
- [Cum este testată securitatea](#cum-este-testată-securitatea)
- [Avertismentul „datele seifului nu corespund”](#avertismentul-datele-seifului-nu-corespund)
- [Securitate maximă](#securitate-maximă)
- [Verificarea că serverul rulează codul oficial](#verificarea-că-serverul-rulează-codul-oficial)
- [Am pierdut passkey-ul sau telefonul](#am-pierdut-passkey-ul-sau-telefonul)
- [Codul de recuperare](#codul-de-recuperare)
- [Deblocarea cu passkey](#deblocarea-cu-passkey)
- [Schimbarea parolei master](#schimbarea-parolei-master)
- [Backup și import](#backup-și-import)
- [Limita contului gratuit](#limita-contului-gratuit)
- [Limba](#limba)
- [Recomandări](#recomandări)

## Cum funcționează

Ai două chei, cu roluri diferite:

| Cheia | Deschide | Unde stă |
|---|---|---|
| **Passkey** (amprentă, Face ID, Windows Hello, PIN, cheie de securitate) | **contul** | pe dispozitiv / în managerul de parole; serverul are doar cheia publică |
| **Parola master** | **seiful** (codurile 2FA) | doar la tine; nu e trimisă niciodată la server |

Browserul derivă din parola master o cheie (Argon2id), care deschide o cheie
aleatoare a seifului, cu care e criptat fiecare cod 2FA și fiecare parolă (AES-256-GCM).
Serverul stochează doar date criptate. Modelul complet de securitate e în README.

## Managerul de parole

Tab-ul **Parole** păstrează conturi — nume, utilizator, parolă, linkuri (doar
http/https), notițe — criptate în browser ca și codurile 2FA. Codurile 2FA rămân
în tab-ul lor și nu se atașează la conturi, intenționat: cine ar afla doar parola
master nu ar găsi ambii factori în același loc.

| Funcție | Detalii |
|---|---|
| Generator | Fraze EFF (3–10 cuvinte; 5 cuvinte ≈ 64 de biți) sau parole aleatoare (8–64 de caractere, seturi alese, opțional fără caractere asemănătoare). Aleator uniform din `crypto.getRandomValues`, cu rejection sampling. |
| Copiere | Utilizator / parolă / link dintr-o atingere; clipboard-ul se golește după 30 s. |
| Cere parola master | Per element: parola se afișează sau se copiază doar după reintroducerea parolei master. |
| Istoric | Parolele anterioare (ultimele 10), criptate împreună cu elementul. |
| Raport de sănătate | Slabe (scor zxcvbn < 3), reutilizate, mai vechi de un an — calculat în browser. |
| Verificare breșe (opțională, oprită implicit) | API-ul Have I Been Pwned: se trimit doar primele 5 caractere hex din hash-ul SHA-1, cu padding la răspuns. Se activează din Setări → Preferințe. Operatorul o poate dezactiva complet cu `HIBP_ENABLED=false` (o scoate și din CSP). |
| Import | Exporturi CSV din Chrome/Edge/Brave, Firefox, Safari, Bitwarden, 1Password (Setări → Backup). Procesat în browser; șterge apoi CSV-ul necriptat. Secretele 2FA din CSV nu se atașează la conturi. |
| Limite | Plan gratuit: `PASSWORD_LIMIT` (20 pe otp.bbutech.ro). `PASSWORD_LIMIT=0` dezactivează managerul de parole pe o instanță. |

Nu există încă o extensie de completare automată în browser: folosește copiere/lipire.

## Cerințe pentru parola master

Dacă baza de date a serverului ar fi furată, parola master e singurul lucru care
protejează seiful împotriva ghicirii offline. Parolele master noi trebuie să aibă
minimum 12 caractere **și** scorul zxcvbn 4 (≥ 10¹⁰ încercări estimate). Cuvintele
comune, tiparele de tastatură, datele și cuvintele legate de aplicație (vaultotp,
bbutech, parola…) sunt penalizate. Cel mai simplu: 4–5 cuvinte fără legătură, de
exemplu din generatorul de fraze.

## Conectarea unui dispozitiv nou

**Pasul 1: intri în cont cu un passkey.**

| Ai | Ce faci |
|---|---|
| Un **passkey sincronizat** (iCloud Keychain, Google Password Manager) | Apare pe dispozitivul nou. Apeși **Autentificare cu passkey**. |
| Un passkey **pe telefon** | Pe dispozitivul nou, browserul afișează un cod QR; îl scanezi cu telefonul și confirmi acolo. Apoi **Setări → Passkey-uri → Adaugă passkey** creează un passkey pentru dispozitivul nou (confirmi încă o dată cu un passkey). |
| **Niciun passkey la îndemână** | **Am pierdut passkey-ul** + codul de recuperare. Pe o instanță privată, administratorul poate rula și `npm run enroll-token`. |

Nu există aprobare de pe alt dispozitiv și nici email: dovada e passkey-ul.
Fiecare autentificare apare în **Setări → Activitate recentă**.

**Pasul 2: deblochezi seiful.**

- Implicit, **cu parola master**.
- **Fără parolă** doar dacă *deblocarea cu passkey* e activată pentru passkey-ul
  cu care te-ai autentificat **și** dispozitivul suportă extensia WebAuthn PRF.
  Un passkey sincronizat e același passkey, deci setarea se păstrează; un passkey
  nou adăugat pornește fără ea.

Pe dispozitiv nu rămâne nimic decriptat. După blocarea automată, un refresh sau
închiderea paginii, deblochezi din nou.

## Am uitat parola master

> **Nimeni nu poate reseta parola master în locul tău — nici operatorul
> serverului.** Seiful e criptat cu ea. Codul de recuperare **nu** o înlocuiește.

Ce poți face, în ordine:

1. **Cheia de urgență** (dacă ți-ai creat-o): pe ecranul *Seif blocat* alegi
   **Resetează cu cheia de urgență**, o introduci și alegi o parolă master nouă.
   Totul se păstrează, recriptat cu o cheie nouă, și primești o cheie de urgență
   nouă (cea folosită nu mai funcționează).
2. **Deblocarea cu passkey.** Dacă era activată și ai încă acel passkey:
   Deconectare, apoi **Autentificare cu passkey** — seiful se deschide fără
   parolă. Mută-ți codurile (**Editează → Copiază URI otpauth**, apoi le adaugi
   în alt autentificator sau într-un cont nou). Schimbarea parolei master cere în
   prezent parola veche, deci nu poți seta o parolă nouă din această stare.
3. **Un backup criptat** pentru care știi parola activă la momentul exportului:
   creezi un cont nou și îl imporți (**Setări → Backup**).
4. **Niciuna:** datele sunt pierdute. Folosește codurile de rezervă / procedura
   de recuperare a fiecărui serviciu (Google, banca etc.), apoi șterge contul
   VaultOTP și începe din nou.

Prevenție: creează o cheie de urgență, notează parola master offline și exportă
periodic un backup criptat.

## Cheia de urgență

Opțională, recomandată. **Setări → Cheie de urgență → Creează** (confirmi parola
master). Browserul generează 256 de biți aleatori, afișați o singură dată ca 56
de caractere (14 grupuri de 4, cu sumă de control care prinde greșelile de
tastare), oferiți și ca fișier `.txt`. Serverul păstrează doar cheia seifului
criptată cu o cheie derivată din ea (HKDF → AES-256-GCM, separat de împachetările
cu parola și cu PRF).

| | |
|---|---|
| Scop | Setezi o parolă master nouă când o uiți, fără pierdere de date |
| După folosire | Înlocuită cu o cheie de urgență nouă; cea veche nu mai deschide nimic |
| Schimbarea obișnuită a parolei | O anulează (împacheta vechea cheie a seifului) — creează una nouă |
| Ca s-o folosească, un atacator ar avea nevoie și | să se autentifice în contul tău (passkey sau cod de recuperare) |
| Păstreaz-o | Offline (tipărită / stick protejat), separat de passkey-uri și de codul de recuperare |

## Confirmări cu passkey

Acțiunile care pot distruge sau prelua date — **editarea sau ștergerea unui
element**, schimbarea parolei master, adăugarea/ștergerea passkey-urilor, cheia
de urgență, un cod de recuperare nou, ștergerea contului — cer o verificare cu
passkey mai nouă de 5 minute (`REAUTH_WINDOW_SECONDS`). Un cookie de sesiune furat
nu poate, singur, modifica sau șterge nimic.


## Cum este testată securitatea

Un rezumat netehnic al testelor automate, al testelor end-to-end și al testului de
penetrare: [Cum este testată securitatea VaultOTP](SECURITY_TESTING.ro.md).

## Generatorul de parole

Butonul cu cheie din bara seifului deschide generatorul. Același generator îl ai și
la „Generator”, când adaugi sau modifici o parolă. Totul se întâmplă în browserul tău.

| Opțiune | Rezultat |
|---|---|
| Ușor de pronunțat | doar litere |
| Ușor de citit | fără caractere care se confundă (l, 1, O, 0) |
| Toate caracterele | litere, cifre și simboluri, după bifele alese |
| Frază | 3–12 cuvinte aleatoare, cu separatorul ales |

Lungime: 8–99 de caractere. Istoricul sesiunii arată doar parolele copiate sau folosite
de la ultima deblocare; există doar în acel tab și se șterge la blocare.

La crearea seifului și la schimbarea parolei master, **Generează o parolă master**
propune o frază de 6 cuvinte (circa 80 de biți), care respectă mereu cerințele. Ambele
câmpuri arată complexitatea în timp real, iar confirmarea îți spune dacă se potrivește.

## Avertismentul „datele seifului nu corespund”

Fiecare element are o versiune ascunsă în datele criptate, iar seiful are o
evidență criptată a tuturor elementelor și versiunilor lor. Serverul nu le poate
citi sau falsifica. Fiecare dispozitiv ține minte și cea mai nouă versiune a
seifului pe care a văzut-o.

Dacă serverul (sau cine îl controlează) returnează o copie veche a seifului,
restaurează un element șters, înlocuiește o parolă cu valoarea veche sau ascunde un
element, aplicația afișează un avertisment roșu cu ce a găsit și **blochează orice
modificare**.

- Nu ai făcut nimic neobișnuit: **nu** accepta. Exportă un backup, blochează seiful
  și anunță operatorul serverului.
- Operatorul a anunțat o restaurare din backup (sau ai restaurat tu unul): alege
  **Acceptă starea curentă** (confirmare cu passkey). Starea curentă de pe server
  devine noua referință pe acest dispozitiv.

Avertismentul nu înseamnă că datele au fost citite: ele rămân criptate.

## Securitate maximă

Opțional, pe cont: **Setări → Securitate maximă**. Activează-l conectat cu un
passkey legat de dispozitiv (o cheie de securitate sau un passkey nesincronizat în
iCloud/Google/un manager de parole) și adaugă întâi încă unul.

| Când este activ | |
|---|---|
| Conectare și confirmări | doar passkey-uri legate de dispozitiv; cele sincronizate sunt refuzate de server, iar sesiunile lor sunt închise |
| Deblocare fără parolă (PRF) | oprită, nu poate fi pornită |
| Blocare automată | cel mult 1 minut și ori de câte ori părăsești tab-ul |
| Coduri 2FA | ascunse; o atingere arată codul 10 secunde și îl copiază |
| Clipboard | golit după 10 secunde |
| Parole salvate | parola master cerută la fiecare afișare sau copiere |

## Verificarea că serverul rulează codul oficial

Instalează extensia de browser **VaultOTP Verify**
([extension/README.md](../extension/README.md)). La fiecare vizită verifică că pagina
este exact o versiune oficială semnată; un ✓ verde pe iconiță înseamnă verificat.
Dacă apare un avertisment roșu, nu introduce parola master.
## Am pierdut passkey-ul sau telefonul

- **Ai alt passkey** (alt dispozitiv, o cheie hardware): te autentifici cu el și
  ștergi passkey-ul pierdut din **Setări → Passkey-uri**.
- **Nu ai alt passkey:** pe ecranul de autentificare alegi **Am pierdut
  passkey-ul**, introduci codul de recuperare și înregistrezi un passkey nou.
  Apoi deblochezi cu parola master.

Un passkey pierdut nu poate citi singur codurile — mai e nevoie de parola
master — **cu excepția** cazului în care pe el era activată deblocarea cu
passkey. Atunci șterge-l din Setări cât mai repede.

## Codul de recuperare

- Afișat **o singură dată**, la crearea contului: 32 de caractere, în grupuri de 4.
- Înregistrează un passkey nou când le-ai pierdut pe toate. **Nu decriptează
  seiful.**
- **Se schimbă automat** după fiecare folosire; codul nou e afișat o dată.
- Îl poți regenera oricând: **Setări → Cont → Cod de recuperare nou** (cel vechi
  nu mai funcționează).
- Pe server e păstrat doar ca hash; încercările sunt limitate.
- Păstrează-l offline, separat de parola master.

## Deblocarea cu passkey

Opțională, **dezactivată implicit**. Se activează din **Setări → Passkey-uri**,
pentru passkey-ul cu care ești conectat (confirmi parola master, atingi passkey-ul).

- Seiful se deschide fără parolă la autentificarea cu acel passkey.
- Necesită dispozitiv/browser cu extensia WebAuthn **PRF**.
- Momentan se aplică **doar la autentificare**: după blocarea automată se cere
  parola master (sau te deconectezi și te autentifici din nou cu passkey-ul).
- Se dezactivează pentru toate passkey-urile la schimbarea parolei master.
- Compromisul: cine are passkey-ul tău și îl poate debloca (amprentă, PIN) îți
  poate deschide seiful fără parolă.

## Schimbarea parolei master

**Setări → Parola master** (ai nevoie de parola curentă):

- se generează o **cheie nouă a seifului** și toate intrările sunt recriptate;
- celelalte dispozitive sunt deconectate;
- deblocarea cu passkey trebuie reactivată, iar cheia de urgență creată din nou;
- backup-urile vechi se deschid doar cu parola veche — exportă unul nou.

## Backup și import

| Acțiune | Unde | Observații |
|---|---|---|
| Export criptat | Setări → Backup | JSON cu coduri 2FA și parole; se deschide doar cu parola master activă la export |
| Import | Setări → Backup | backup VaultOTP, fișier text cu linkuri `otpauth://` sau exportul Google Authenticator (`otpauth-migration://`); duplicatele sunt ignorate |
| Adăugare cont | **+** | cameră, imagine QR, link lipit sau secretul Base32 tastat |

Suportat: TOTP cu SHA1/SHA256/SHA512, 6–8 cifre, perioadă 10–300 s. Nesuportat:
HOTP (bazat pe contor) și Steam Guard.

## Limita contului gratuit

Pe instanța publică (`REGISTRATION=open`, de ex. otp.bbutech.ro) fiecare cont
are cel mult `ENTRY_LIMIT` coduri (implicit 5). Limita e impusă de server; la
import, intrările peste limită sunt ignorate. Pentru coduri nelimitate, găzduiește
singur aplicația. Operatorul poate mări limita unui cont:
`UPDATE users SET entry_limit = 50 WHERE id = …`.

## Limba

Interfața e disponibilă în **English** și **Română**. Urmează limba preferată a
browserului (română pentru `ro*`, altfel engleză); o schimbi din subsol sau din
**Setări → Preferințe → Limbă**. Alegerea e reținută în browser.

## Recomandări

- Cel puțin **două passkey-uri** (de ex. telefon + cheie hardware).
- Parola master: o frază de 4–5 cuvinte, folosită doar aici, notată offline.
- Un backup criptat după fiecare cont nou.
- Înainte de a șterge un cod sau contul, dezactivează 2FA la serviciul respectiv
  sau mută codul în altă parte.
