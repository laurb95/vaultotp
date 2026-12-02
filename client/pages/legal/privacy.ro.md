# Politica de confidențialitate

**VaultOTP pe otp.bbutech.ro** · Ultima actualizare: 2 decembrie 2026

**Operator (operator de date):** BBU TECH SRL, CUI 55117742, nr. Reg. Com.
J2026042812001, sediul social Șos. Arcu 59, bl. T11, sc. A, et. 3, ap. 13, Iași
700134, România. Contact: [contact@bbutech.ro](mailto:contact@bbutech.ro).

## Pe scurt

VaultOTP este construit astfel încât să știm cât mai puțin despre tine. Nu cerem
nume, email sau telefon. Codurile tale 2FA și parolele sunt criptate în browser, cu o
cheie derivată din parola ta master, înainte să ajungă la noi. Noi nu avem parola
master și nu putem citi codurile sau parolele salvate.

## Ce date prelucrăm, de ce și cât timp

| Date | Scop și temei | Cât timp |
|---|---|---|
| Cheia publică a passkey-ului, ID-ul lui, contorul de utilizare, numele pe care îl alegi și dacă este sincronizat în cloud (raportat de dispozitiv) | Autentificarea; furnizarea serviciului (art. 6 alin. 1 lit. b GDPR) | Cât timp există contul |
| Date criptate: codurile 2FA, parolele salvate, cheia seifului criptată, parametrii de derivare, evidența de integritate a seifului | Furnizarea serviciului; nu le putem decripta (art. 6 alin. 1 lit. b) | Cât timp există contul |
| Hash-ul codului de recuperare; cheia seifului criptată cu cheia de urgență, doar dacă o creezi (cheia de urgență nu ajunge la noi) | Recuperarea accesului (art. 6 alin. 1 lit. b) | Cât timp există contul, respectiv până o elimini sau schimbi parola master |
| Setarea „Securitate maximă” | Aplicarea modului ales de tine (art. 6 alin. 1 lit. b) | Cât timp există contul |
| Adresa IP și ora evenimentelor de securitate (conectări, passkey-uri adăugate sau șterse, schimbări de parolă); le vezi în Setări → Activitate | Securitatea contului și prevenirea abuzului (interes legitim, art. 6 alin. 1 lit. f) | 30 de zile |
| Cookie de sesiune (strict necesar) | Menținerea autentificării | Maximum 12 ore; expiră după 15 minute de inactivitate |
| Jurnalele de acces ale serverului proxy (adresa IP, ora, adresa paginii, răspunsul, browserul) | Securitate și prevenirea abuzului (interes legitim, art. 6 alin. 1 lit. f) | 7 zile |
| Jurnalele aplicației (doar avertismente și erori, fără adresa IP a fiecărei cereri) | Funcționarea și depanarea serviciului (interes legitim) | Rotite automat, cel mult 30 MB |
| Copii de rezervă ale bazei de date (conțin datele de mai sus, aceleași date criptate) | Recuperarea serviciului după incidente (interes legitim) | 7 zile |
| În browserul tău (stocare locală, nu ajunge la noi): limba, preferințele și cel mai nou număr de versiune al seifului văzut pe acel dispozitiv | Funcționarea aplicației și protecția la rollback | Până ștergi datele site-ului din browser |

Nu folosim cookie-uri de analiză sau marketing, pixeli de urmărire sau publicitate,
și nu vindem date.

## Unde sunt stocate

Serverul aplicației și baza de date se află pe infrastructura proprie BBU TECH SRL,
în Iași, România.

## Furnizori

- **Cloudflare, Inc.** (SUA) ne livrează și protejează site-ul (DNS, conexiune
  securizată, protecție împotriva atacurilor). Tot traficul către otp.bbutech.ro trece
  prin rețeaua Cloudflare, care vede adresa ta IP și cererile tale; datele seifului
  sunt deja criptate în browser, deci Cloudflare nu le poate citi. Cloudflare poate
  seta cookie-uri strict necesare pentru protecția împotriva roboților. Pentru
  transferul în SUA, Cloudflare este certificată conform EU-U.S. Data Privacy
  Framework și folosește clauzele contractuale standard ale Comisiei Europene.
- **Have I Been Pwned** (api.pwnedpasswords.com, Troy Hunt): doar dacă activezi
  verificarea parolelor compromise (Setări → Preferințe), browserul tău trimite
  primele 5 caractere din hash-ul SHA-1 al parolei verificate. Parola și hash-ul
  complet nu sunt trimise. Opțiunea este dezactivată implicit.

## Drepturile tale

Ai dreptul de acces, rectificare, ștergere, restricționare, portabilitate și opoziție
(art. 15–21 GDPR) și dreptul de a depune plângere la Autoritatea Națională de
Supraveghere a Prelucrării Datelor cu Caracter Personal
([www.dataprotection.ro](https://www.dataprotection.ro)).

- **Ștergere:** Setări → Cont → Șterge contul elimină imediat de pe server
  passkey-urile, datele criptate și istoricul. Ele mai există doar în copiile de
  rezervă, cel mult 7 zile.
- **Portabilitate:** Setări → Backup → Export.
- Pentru orice altă cerere: [contact@bbutech.ro](mailto:contact@bbutech.ro).

Pentru că nu îți cerem identitatea, la o cerere prin email te putem ruga să dovedești
că deții contul (de exemplu, conectându-te cu passkey-ul).

## Vârsta minimă

Serviciul este destinat persoanelor de cel puțin 16 ani.

## Limitări pe care trebuie să le cunoști

Dacă pierzi parola master și nu ți-ai creat o cheie de urgență, nimeni, nici noi, nu
poate decripta datele. Codul de recuperare îți permite doar să înregistrezi un
passkey nou.

## Modificări

Dacă schimbăm această politică, publicăm noua versiune pe această pagină, cu data
actualizării.
