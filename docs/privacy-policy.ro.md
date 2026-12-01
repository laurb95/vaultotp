# Politica de confidențialitate — VaultOTP (otp.bbutech.ro)

> **CIORNĂ. Necesită verificare juridică înainte de publicare.** Câmpurile
> marcate `[DE CONFIRMAT]` trebuie completate de operator.

**Operator (operator de date):** BBU TECH SRL, CUI 55117742, nr. Reg. Com. J2026042812001, sediul social Șos. Arcu 59, bl. T11, sc. A, et. 3, ap. 13, Iași 700134. Contact: contact@bbutech.ro.

## Pe scurt

VaultOTP este construit astfel încât să știm cât mai puțin despre tine. Nu
cerem nume, email sau telefon. Codurile tale 2FA și parolele sunt criptate în browser, cu o
cheie derivată din parola ta master, înainte să ajungă la noi. Noi nu avem
parola și nu putem citi codurile.

## Servicii terțe

Doar dacă activezi verificarea parolelor compromise (Setări → Preferințe),
browserul tău trimite către Have I Been Pwned (api.pwnedpasswords.com, operat de
Troy Hunt) primele 5 caractere din hash-ul SHA-1 al parolei verificate. Parola și
hash-ul complet nu sunt trimise. Opțiunea este dezactivată implicit.

## Ce date prelucrăm

| Date | De ce | Cât timp |
|---|---|---|
| Cheia publică a passkey-ului, ID-ul lui, contorul de utilizare și numele dispozitivului pe care îl alegi | Autentificare (executarea contractului / furnizarea serviciului) | Cât timp există contul |
| Date criptate: codurile 2FA, cheia seifului criptată, parametrii de derivare | Furnizarea serviciului; nu le putem decripta | Cât timp există contul |
| Hash-ul codului de recuperare | Recuperarea contului | Cât timp există contul |
| Cheia seifului criptată cu cheia de urgență (doar dacă o creezi; cheia de urgență nu ajunge la noi) | Resetarea parolei master fără pierdere de date | Până o elimini, o înlocuiești sau schimbi parola master |
| Parolele salvate în managerul de parole (criptate; nu le putem decripta) | Furnizarea serviciului | Cât timp există contul |
| Adresa IP și ora evenimentelor de securitate (autentificări, passkey-uri adăugate/șterse, schimbări de parolă) | Securitatea contului; le vezi în Setări → Activitate | 30 de zile |
| Evidența de integritate a seifului (criptată; nu o putem citi) și numărul ei de secvență | Detectarea datelor restaurate sau modificate pe server (protecție la rollback) | Cât timp există contul |
| Setarea „Securitate maximă” (activă/inactivă) și dacă fiecare passkey este sincronizat în cloud (raportat de dispozitiv) | Aplicarea modului de securitate maximă | Cât timp există contul |
| Cookie de sesiune (strict necesar) | Menținerea autentificării | Maxim 12 ore; expiră după 15 minute de inactivitate |
| În browserul tău (stocare locală, nu ajunge la noi): limba, preferințele și cel mai mare număr de secvență al seifului văzut pe acel dispozitiv | Funcționarea aplicației și protecția la rollback | Până ștergi datele site-ului din browser |
| Jurnale tehnice ale serverului (IP, URL, cod de răspuns) | Securitate, prevenirea abuzului | [DE CONFIRMAT: perioada de rotație a jurnalelor] |

Nu folosim cookie-uri de analiză sau marketing, nu folosim pixeli de urmărire
și nu vindem sau transmitem date către terți.

## Unde sunt stocate

[DE CONFIRMAT: furnizorul și țara serverului; dacă este infrastructura proprie BBU Tech, locația centrului de date].

## Drepturile tale

Ai dreptul de acces, rectificare, ștergere, restricționare, portabilitate și
opoziție (art. 15–21 GDPR), precum și dreptul de a depune plângere la ANSPDCP
(www.dataprotection.ro).

- **Ștergere:** Setări → Cont → Șterge contul elimină imediat de pe server
  passkey-urile, codurile criptate și istoricul. [DE CONFIRMAT: perioada de
  retenție a copiilor de rezervă ale serverului.]
- **Portabilitate:** Setări → Backup → Export criptat.
- Pentru orice altă cerere: contact@bbutech.ro.

Pentru că nu îți cerem identitatea, la o cerere prin email este posibil să te
rugăm să dovedești că deții contul (de exemplu, autentificându-te cu passkey-ul).

## Limitări pe care trebuie să le cunoști

Dacă pierzi parola master și nu ți-ai creat o cheie de urgență, nimeni, nici noi,
nu poate decripta datele. Codul de recuperare îți permite doar să înregistrezi un
passkey nou.
