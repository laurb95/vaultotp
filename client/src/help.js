// In-app help, English + Romanian. Mirrors docs/USER_GUIDE.md and
// docs/USER_GUIDE.ro.md; keep all three in sync with the app's actual behaviour
// (describe what it does today, not what is planned).
import { h, icon, mount } from './dom.js';
import { t, getLang } from './i18n.js';

const p = (...c) => h('p', {}, ...c);
const ol = (...items) => h('ol', {}, items.map((i) => h('li', {}, i)));
const ul = (...items) => h('ul', {}, items.map((i) => h('li', {}, i)));
const b = (s) => h('strong', {}, s);
const note = (...c) => h('p', { class: 'warn' }, ...c);

const CONTENT = {
  ro: ({ entryLimit, freeTier, privateMode, passwordLimit, version, source }) => [
    {
      id: 'basics',
      title: 'Cum funcționează, pe scurt',
      body: [
        p('Ai două chei, cu roluri diferite:'),
        ul(
          [b('Passkey-ul'), ' (amprentă, Face ID, Windows Hello, PIN sau cheie de securitate) îți deschide ', b('contul'), '.'],
          [b('Parola master'), ' îți deschide ', b('seiful'), ': codurile 2FA și parolele sunt criptate în browser cu o cheie derivată din ea.'],
        ),
        p('Parola master nu ajunge niciodată pe server. Pe server sunt doar date criptate, pe care nici noi nu le putem citi.'),
      ],
    },
    {
      id: 'passwords',
      title: 'Managerul de parole',
      body: [
        p('Tab-ul „Parole” păstrează conturi (nume, utilizator, parolă, linkuri, notițe), criptate în browser exact ca și codurile 2FA. Codurile 2FA rămân separat, în tab-ul lor, intenționat: dacă cineva ar afla parola master, nu le-ar găsi legate de parole.'),
        ul(
          [b('Generator:'), ' fraze din lista EFF (5 cuvinte ≈ 64 de biți) sau parole aleatoare de 8–64 de caractere. Recomandat: frazele, ușor de tastat și greu de ghicit.'],
          [b('Copiere:'), ' utilizatorul și parola se copiază dintr-o atingere; clipboard-ul se golește după 30 de secunde.'],
          [b('Cere parola master:'), ' pentru conturile importante bifează opțiunea; parola se afișează sau se copiază doar după ce reintroduci parola master.'],
          [b('Istoric:'), ' la fiecare schimbare, parola veche se păstrează (ultimele 10), criptată.'],
          [b('Sănătate:'), ' raportul arată parolele slabe, reutilizate sau mai vechi de un an. Analiza se face în browser.'],
          [b('Parole compromise (opțional):'), ' din Setări → Preferințe poți activa verificarea în Have I Been Pwned. Se trimit doar primele 5 caractere din hash-ul SHA-1 al parolei; parola nu pleacă de pe dispozitiv.'],
          [b('Import din browser:'), ' exportă parolele ca CSV din Chrome, Edge, Firefox, Safari sau Bitwarden și importă fișierul din Setări → Backup. Șterge apoi fișierul CSV, pentru că e necriptat.'],
          [b('Linkuri:'), ' se acceptă doar http/https; linkurile javascript: sau data: sunt respinse.'],
        ),
        freeTier ? p(`Contul gratuit include ${passwordLimit} parole.`) : null,
      ],
    },
    {
      id: 'master-policy',
      title: 'De ce parola master trebuie să fie „foarte puternică”',
      body: [
        p('Dacă baza de date a serverului ar fi furată, singurul lucru care îți protejează seiful este parola master: un atacator ar putea încerca parole offline, fără limită. De aceea aplicația acceptă doar parole master estimate la peste 10 miliarde de încercări (scor 4 din 4) și de minimum 12 caractere.'),
        p('Cea mai simplă cale: 4–5 cuvinte fără legătură între ele, de exemplu generate de generatorul de fraze.'),
      ],
    },
    {
      id: 'new-device',
      title: 'Conectarea unui dispozitiv nou',
      body: [
        p(b('Pasul 1: intri în cont cu un passkey.'), ' Ai trei variante:'),
        ul(
          [b('Passkey sincronizat'), ' (iCloud Keychain, Google Password Manager): apare direct pe dispozitivul nou. Apeși „Autentificare cu passkey”.'],
          [b('Passkey de pe telefon'), ': pe laptop, browserul îți arată un cod QR; îl scanezi cu telefonul și confirmi acolo. Apoi, din Setări → Passkey-uri → „Adaugă passkey”, poți crea un passkey propriu pentru dispozitivul nou (ți se cere încă o confirmare cu passkey-ul).'],
          [b('Niciun passkey la îndemână'), ': folosește „Am pierdut passkey-ul” și codul de recuperare.',
            privateMode ? ' Pe un server privat, administratorul poate genera și un link de înrolare (npm run enroll-token).' : ''],
        ),
        p(b('Pasul 2: deblochezi seiful.'), ' Implicit, cu parola master. Fără parolă doar dacă ai activat „deblocarea cu passkey” pentru passkey-ul folosit și dispozitivul suportă extensia PRF; un passkey sincronizat păstrează această setare, unul nou adăugat nu.'),
        p('Pe dispozitiv nu rămâne nimic decriptat: după blocarea automată, un refresh sau închiderea paginii, seiful trebuie deblocat din nou. Fiecare autentificare apare în Setări → Activitate recentă.'),
      ],
    },
    {
      id: 'forgot-password',
      title: 'Am uitat parola master',
      body: [
        note('Nimeni nu poate reseta parola master în locul tău, nici noi: seiful e criptat cu ea. Codul de recuperare NU o înlocuiește.'),
        p('Ce poți încerca, în ordine:'),
        ol(
          [b('Cheia de urgență.'), ' Dacă ți-ai creat-o: pe ecranul „Seif blocat” alegi „Resetează cu cheia de urgență”, o introduci și alegi o parolă master nouă. Toate datele se păstrează și primești o cheie de urgență nouă.'],
          [b('Deblocarea cu passkey.'), ' Dacă ai activat-o și ai încă acel passkey: Deconectare, apoi „Autentificare cu passkey”. Seiful se deschide fără parolă. Mută-ți codurile (Editează → „Copiază URI otpauth”, apoi le adaugi în alt autentificator sau într-un cont nou). Schimbarea parolei master cere în prezent parola veche, deci nu o poți reseta din această stare.'],
          [b('Un backup criptat.'), ' Dacă ai un backup și știi parola care era activă la momentul exportului: creează un cont nou și importă-l din Setări → Backup.'],
          [b('Recuperarea la fiecare serviciu.'), ' Dacă nu ai niciuna dintre variante, codurile sunt pierdute. Folosește codurile de rezervă sau procedura de recuperare a fiecărui serviciu (Google, banca etc.), apoi poți șterge contul VaultOTP și începe din nou.'],
        ),
        p('Ca să nu ajungi aici: creează o cheie de urgență (Setări → Cheie de urgență), notează parola master offline și fă periodic un backup criptat.'),
      ],
    },
    {
      id: 'lost-passkey',
      title: 'Am pierdut passkey-ul sau telefonul',
      body: [
        ul(
          [b('Ai alt passkey'), ' (alt dispozitiv, o cheie hardware): te autentifici cu el, apoi ștergi passkey-ul pierdut din Setări → Passkey-uri.'],
          [b('Nu ai alt passkey'), ': pe ecranul de autentificare alegi „Am pierdut passkey-ul”, introduci codul de recuperare și înregistrezi un passkey nou. Apoi deblochezi seiful cu parola master.'],
        ),
        p('Un passkey pierdut nu e suficient, singur, pentru a citi codurile: mai trebuie parola master, cu excepția cazului în care pe el era activată deblocarea cu passkey. În acel caz, șterge-l cât mai repede din Setări.'),
      ],
    },
    {
      id: 'recovery-code',
      title: 'Codul de recuperare',
      body: [
        ul(
          'Îl primești o singură dată, la crearea contului: 32 de caractere, în grupuri de câte 4.',
          'Îți permite să înregistrezi un passkey nou când le-ai pierdut pe toate. Nu decriptează seiful.',
          'După ce îl folosești, se generează automat altul, afișat tot o singură dată.',
          'Îl poți regenera oricând din Setări → Cont → „Cod de recuperare nou”; cel vechi nu mai funcționează.',
          'Păstrează-l offline, separat de parola master.',
        ),
      ],
    },
    {
      id: 'prf',
      title: 'Deblocarea cu passkey',
      body: [
        p('Opțională, dezactivată implicit. Se activează din Setări → Passkey-uri, pentru passkey-ul cu care ești conectat (confirmi parola master și atingi passkey-ul).'),
        ul(
          'Seiful se deschide fără parolă la autentificarea cu acel passkey.',
          'Funcționează doar pe dispozitive și browsere care suportă extensia WebAuthn PRF.',
          'Momentan se aplică doar la autentificare. După blocarea automată, ecranul cere parola master; ca alternativă, te deconectezi și te autentifici din nou cu passkey-ul.',
          'Se dezactivează automat pentru toate passkey-urile când schimbi parola master.',
        ),
        p('Compromisul: cine are passkey-ul tău și îl poate debloca (amprentă, PIN) îți poate deschide seiful fără parolă.'),
      ],
    },
    {
      id: 'change-password',
      title: 'Schimbarea parolei master',
      body: [
        p('Din Setări → Parola master. Ai nevoie de parola curentă.'),
        ul(
          'Se generează o cheie nouă a seifului și toate codurile sunt recriptate.',
          'Celelalte dispozitive sunt deconectate.',
          'Deblocarea cu passkey trebuie reactivată, iar cheia de urgență creată din nou.',
          'Backup-urile vechi se deschid în continuare doar cu parola veche: fă un backup nou.',
        ),
      ],
    },
    {
      id: 'emergency-key',
      title: 'Cheia de urgență',
      body: [
        p('Opțională, dar recomandată. O creezi din Setări → Cheie de urgență, confirmând parola master. Este o cheie aleatoare de 256 de biți, afișată o singură dată (56 de caractere); serverul păstrează doar cheia seifului criptată cu ea.'),
        ul(
          'Îți permite să setezi o parolă master nouă dacă o uiți, fără pierdere de date.',
          'După folosire se înlocuiește automat cu una nouă.',
          'Schimbarea obișnuită a parolei master o anulează: creează apoi una nouă.',
          'Pentru a o folosi, cineva trebuie să se poată și autentifica în contul tău (passkey sau cod de recuperare). Păstreaz-o totuși offline, separat de passkey-uri și de codul de recuperare.',
        ),
      ],
    },
    {
      id: 'confirmations',
      title: 'De ce îți cere uneori passkey-ul din nou',
      body: [
        p('Pentru acțiunile care pot distruge sau prelua date — editarea sau ștergerea unui element, schimbarea parolei master, passkey-uri, cheia de urgență, ștergerea contului — aplicația cere o confirmare cu passkey dacă ultima e mai veche de 5 minute. Astfel, chiar dacă cineva ar obține o sesiune deschisă, nu poate modifica sau șterge nimic fără dispozitivul tău.'),
      ],
    },
    {
      id: 'max-security',
      title: 'Securitate maximă',
      body: [
        p('Un mod opțional (Setări → Securitate maximă) pentru conturile care au nevoie de cea mai mare protecție.'),
        ul(
          [b('Doar passkey-uri legate de dispozitiv'), ': chei de securitate (YubiKey etc.) sau passkey-uri care nu sunt sincronizate în iCloud, Google sau un manager de parole. Serverul refuză orice passkey sincronizat, la conectare și la confirmări.'],
          [b('Fără deblocare fără parolă'), ' (PRF): parola master e cerută la fiecare deblocare.'],
          [b('Blocare rapidă'), ': după 1 minut de inactivitate și imediat ce părăsești tab-ul.'],
          [b('Coduri ascunse'), ': codurile 2FA apar doar 10 secunde după ce le atingi; clipboard-ul se golește după 10 secunde.'],
          [b('Parola master la fiecare parolă'), ' afișată sau copiată din manager.'],
        ),
        note('Înainte să-l activezi, adaugă cel puțin două passkey-uri legate de dispozitiv (de exemplu două chei de securitate) și păstrează codul de recuperare. Activarea se face conectat cu un astfel de passkey.'),
      ],
    },
    {
      id: 'generator',
      title: 'Generatorul de parole',
      body: [
        p('Butonul cu cheie din bara seifului deschide generatorul. Parolele sunt create în browser, cu un generator criptografic, și nu ajung nicăieri.'),
        ul(
          [b('Ușor de pronunțat'), ': doar litere.'],
          [b('Ușor de citit'), ': fără caractere care se confundă (l, 1, O, 0).'],
          [b('Toate caracterele'), ': litere, cifre și simboluri, după bifele alese.'],
          [b('Frază'), ': cuvinte aleatoare, ușor de ținut minte și de tastat.'],
        ),
        p('Lungimea se alege între 8 și 99 de caractere. Istoricul arată doar parolele copiate sau folosite de la ultima deblocare și se șterge când seiful se blochează.'),
        p('La crearea seifului și la schimbarea parolei master, „Generează o parolă master” propune o frază de 6 cuvinte care respectă cerințele. Notează-o înainte să continui.'),
      ],
    },
    {
      id: 'rollback',
      title: 'Avertismentul „datele seifului nu corespund”',
      body: [
        p('Fiecare element are un număr de versiune ascuns în datele criptate, iar seiful are o evidență criptată a tuturor elementelor și versiunilor lor. Serverul nu le poate citi sau falsifica. Fiecare dispozitiv ține minte și cea mai nouă versiune a seifului pe care a văzut-o.'),
        p('Dacă serverul (sau cineva care l-a compromis) returnează o copie veche a seifului, restaurează un element șters, înlocuiește o parolă cu varianta veche sau ascunde un element, aplicația observă și afișează avertismentul. Modificările sunt blocate până decizi.'),
        ul(
          [b('Nu ai făcut nimic neobișnuit?'), ' Nu accepta. Exportă un backup, blochează seiful și anunță operatorul serverului.'],
          [b('Operatorul a restaurat un backup'), ' sau ai restaurat tu unul? Atunci e normal: apasă „Acceptă starea curentă” (cere confirmare cu passkey).'],
        ),
        note('Avertismentul nu înseamnă că cineva ți-a citit datele: ele rămân criptate. Înseamnă că poate primești o versiune veche a lor.'),
      ],
    },
    {
      id: 'backup',
      title: 'Backup și import',
      body: [
        ul(
          [b('Export criptat'), ' (Setări → Backup): un fișier JSON care se deschide doar cu parola master activă la momentul exportului.'],
          [b('Import'), ': backup VaultOTP, fișier text cu linkuri otpauth:// sau exportul Google Authenticator (otpauth-migration://). Codurile duplicate sunt ignorate.'],
          [b('Adăugare cont'), ': cameră, imagine cu cod QR, link lipit sau introducere manuală a secretului.'],
        ),
        freeTier ? p(`Contul gratuit are o limită de ${entryLimit} coduri; la import, ce depășește limita nu se adaugă.`) : null,
      ],
    },
    freeTier && {
      id: 'limit',
      title: `Limita de ${entryLimit} coduri`,
      body: [
        p(`Contul gratuit include ${entryLimit} coduri 2FA. Poți șterge un cod pe care nu-l mai folosești ca să faci loc altuia.`),
        p('Pentru coduri nelimitate, VaultOTP este open-source și îl poți găzdui pe serverul tău.'),
      ],
    },
    {
      id: 'updates',
      title: 'Versiune, actualizări și verificarea codului',
      body: [
        p('Acest server rulează VaultOTP ', b(version ? `v${version}` : '?'), '. Versiunile oficiale sunt publicate, semnate, pe ', source ? h('a', { href: `${source}/releases`, target: '_blank', rel: 'noopener noreferrer' }, 'GitHub') : 'GitHub', '; ce s-a schimbat găsești în CHANGELOG.'),
        p('Extensia de browser ', b('VaultOTP Verify'), ' verifică la fiecare vizită că pagina este exact o versiune oficială semnată și te avertizează înainte să introduci parola master dacă nu este.'),
        privateMode ? p('Administrator: actualizarea se face de pe server cu ', h('code', {}, 'deploy/update.sh latest private'), ' (backup automat, build verificat față de semnătură, verificare live). Detalii în docs/UPDATING.ro.md.') : null,
      ],
    },
    {
      id: 'tips',
      title: 'Recomandări',
      body: [
        ul(
          'O cheie de urgență, păstrată offline.',
          'Cel puțin două passkey-uri (de exemplu telefon + cheie hardware).',
          'Parola master: o frază de 4–5 cuvinte, folosită doar aici, notată offline.',
          'Un backup criptat după fiecare cont nou adăugat.',
          'Înainte de a șterge un cod sau contul, dezactivează 2FA la serviciul respectiv sau mută codul în altă parte.',
        ),
      ],
    },
  ],

  en: ({ entryLimit, freeTier, privateMode, passwordLimit, version, source }) => [
    {
      id: 'basics',
      title: 'How it works, in short',
      body: [
        p('You have two keys with different jobs:'),
        ul(
          [b('Your passkey'), ' (fingerprint, Face ID, Windows Hello, PIN or a security key) opens your ', b('account'), '.'],
          [b('Your master password'), ' opens your ', b('vault'), ': the 2FA codes and passwords are encrypted in your browser with a key derived from it.'],
        ),
        p('The master password never reaches the server. The server only holds encrypted data that not even we can read.'),
      ],
    },
    {
      id: 'passwords',
      title: 'The password manager',
      body: [
        p('The “Passwords” tab keeps logins (name, username, password, links, notes), encrypted in your browser exactly like the 2FA codes. The 2FA codes stay in their own tab on purpose: someone who learned your master password would not find them attached to the passwords.'),
        ul(
          [b('Generator:'), ' passphrases from the EFF list (5 words ≈ 64 bits) or random passwords of 8–64 characters. Passphrases are recommended: easy to type, hard to guess.'],
          [b('Copying:'), ' copy the username or password with one tap; the clipboard is cleared after 30 seconds.'],
          [b('Ask for the master password:'), ' tick it for important accounts; the password is shown or copied only after you re-enter your master password.'],
          [b('History:'), ' every time you change a password, the old one is kept (last 10), encrypted.'],
          [b('Health:'), ' the report lists weak, reused and year-old passwords. The analysis runs in your browser.'],
          [b('Breached passwords (optional):'), ' in Settings → Preferences you can enable the Have I Been Pwned check. Only the first 5 characters of the password’s SHA-1 hash are sent; the password never leaves your device.'],
          [b('Import from your browser:'), ' export your passwords as CSV from Chrome, Edge, Firefox, Safari or Bitwarden and import the file in Settings → Backup. Delete the CSV afterwards: it is unencrypted.'],
          [b('Links:'), ' only http/https are accepted; javascript: or data: links are refused.'],
        ),
        freeTier ? p(`The free account includes ${passwordLimit} passwords.`) : null,
      ],
    },
    {
      id: 'master-policy',
      title: 'Why the master password must be “very strong”',
      body: [
        p('If the server’s database were stolen, the only thing protecting your vault is the master password: an attacker could try passwords offline, without limits. That is why the app only accepts master passwords estimated at more than 10 billion guesses (score 4 of 4) and at least 12 characters long.'),
        p('The easiest way: 4–5 unrelated words, for example from the passphrase generator.'),
      ],
    },
    {
      id: 'new-device',
      title: 'Signing in on a new device',
      body: [
        p(b('Step 1: sign in with a passkey.'), ' Three options:'),
        ul(
          [b('A synced passkey'), ' (iCloud Keychain, Google Password Manager) shows up on the new device by itself. Press “Sign in with passkey”.'],
          [b('A passkey on your phone'), ': on the laptop, the browser shows a QR code; scan it with your phone and confirm there. Then, in Settings → Passkeys → “Add passkey”, you can create a passkey for the new device itself (you confirm once more with a passkey).'],
          [b('No passkey at hand'), ': use “I lost my passkey” and your recovery code.',
            privateMode ? ' On a private server, the administrator can also issue an enrollment link (npm run enroll-token).' : ''],
        ),
        p(b('Step 2: unlock the vault.'), ' By default with your master password. Without the password only if you enabled “passkey unlock” for the passkey you used and the device supports the PRF extension; a synced passkey keeps that setting, a newly added one does not.'),
        p('Nothing decrypted stays on the device: after auto-lock, a refresh or closing the page, you unlock the vault again. Every sign-in appears in Settings → Recent activity.'),
      ],
    },
    {
      id: 'forgot-password',
      title: 'I forgot my master password',
      body: [
        note('Nobody can reset the master password for you, not even us: the vault is encrypted with it. The recovery code does NOT replace it.'),
        p('What you can try, in order:'),
        ol(
          [b('Your emergency key.'), ' If you created one: on the “Vault locked” screen choose “Reset with emergency key”, enter it and choose a new master password. All data is kept and you get a new emergency key.'],
          [b('Passkey unlock.'), ' If you enabled it and still have that passkey: Sign out, then “Sign in with passkey”. The vault opens without the password. Move your codes out (Edit → “Copy otpauth URI”, then add them to another authenticator or a new account). Changing the master password currently requires the old one, so you cannot reset it from here.'],
          [b('An encrypted backup.'), ' If you have a backup and know the password that was active when you exported it: create a new account and import it in Settings → Backup.'],
          [b('Each service’s own recovery.'), ' If neither applies, the codes are lost. Use the backup codes or recovery process of each service (Google, your bank, etc.), then you can delete the VaultOTP account and start over.'],
        ),
        p('To avoid this: create an emergency key (Settings → Emergency key), write the master password down offline and export an encrypted backup regularly.'),
      ],
    },
    {
      id: 'lost-passkey',
      title: 'I lost my passkey or phone',
      body: [
        ul(
          [b('You have another passkey'), ' (another device, a hardware key): sign in with it, then delete the lost passkey in Settings → Passkeys.'],
          [b('You have no other passkey'), ': on the sign-in screen choose “I lost my passkey”, enter your recovery code and register a new passkey. Then unlock the vault with your master password.'],
        ),
        p('A lost passkey alone is not enough to read your codes: the master password is still needed, unless passkey unlock was enabled on it. In that case, delete it from Settings as soon as possible.'),
      ],
    },
    {
      id: 'recovery-code',
      title: 'The recovery code',
      body: [
        ul(
          'You get it once, when you create the account: 32 characters in groups of 4.',
          'It lets you register a new passkey when you have lost all of them. It does not decrypt the vault.',
          'After you use it, a new one is generated automatically and also shown only once.',
          'You can regenerate it at any time in Settings → Account → “New recovery code”; the old one stops working.',
          'Keep it offline, separate from your master password.',
        ),
      ],
    },
    {
      id: 'prf',
      title: 'Passkey unlock',
      body: [
        p('Optional, off by default. Turn it on in Settings → Passkeys for the passkey you are signed in with (you confirm the master password and touch the passkey).'),
        ul(
          'The vault opens without the password when you sign in with that passkey.',
          'It only works on devices and browsers that support the WebAuthn PRF extension.',
          'For now it applies only at sign-in. After auto-lock, the screen asks for the master password; alternatively, sign out and sign in again with the passkey.',
          'It is switched off for all passkeys when you change the master password.',
        ),
        p('The trade-off: anyone who has your passkey and can unlock it (fingerprint, PIN) can open your vault without the password.'),
      ],
    },
    {
      id: 'change-password',
      title: 'Changing the master password',
      body: [
        p('In Settings → Master password. You need the current password.'),
        ul(
          'A new vault key is generated and every code is re-encrypted.',
          'Other devices are signed out.',
          'Passkey unlock must be enabled again and the emergency key re-created.',
          'Old backups still open only with the old password: export a new backup.',
        ),
      ],
    },
    {
      id: 'emergency-key',
      title: 'The emergency key',
      body: [
        p('Optional, but recommended. Create it in Settings → Emergency key by confirming your master password. It is a random 256-bit key shown only once (56 characters); the server only stores your vault key encrypted with it.'),
        ul(
          'It lets you set a new master password if you forget it, without losing data.',
          'After use, it is replaced automatically by a new one.',
          'A normal master-password change retires it: create a new one afterwards.',
          'To use it, someone must also be able to sign in to your account (passkey or recovery code). Still, keep it offline, separate from your passkeys and recovery code.',
        ),
      ],
    },
    {
      id: 'confirmations',
      title: 'Why it sometimes asks for your passkey again',
      body: [
        p('For actions that could destroy or take over data — editing or deleting an item, changing the master password, passkeys, the emergency key, deleting the account — the app asks for a passkey confirmation if the last one is older than 5 minutes. So even if someone obtained an open session, they could not change or delete anything without your device.'),
      ],
    },
    {
      id: 'max-security',
      title: 'Maximum security',
      body: [
        p('An optional mode (Settings → Maximum security) for accounts that need the highest protection.'),
        ul(
          [b('Device-bound passkeys only'), ': security keys (YubiKey etc.) or passkeys not synced to iCloud, Google or a password manager. The server refuses every synced passkey, for sign-in and for confirmations.'],
          [b('No unlock without password'), ' (PRF): the master password is required on every unlock.'],
          [b('Fast locking'), ': after 1 minute of inactivity and as soon as you leave the tab.'],
          [b('Hidden codes'), ': 2FA codes appear for 10 seconds after you tap them; the clipboard is cleared after 10 seconds.'],
          [b('Master password for every password'), ' shown or copied from the manager.'],
        ),
        note('Before turning it on, add at least two device-bound passkeys (for example two security keys) and keep your recovery code. You turn it on while signed in with such a passkey.'),
      ],
    },
    {
      id: 'generator',
      title: 'Password generator',
      body: [
        p('The key button in the vault toolbar opens the generator. Passwords are created in your browser with a cryptographic random generator and are never sent anywhere.'),
        ul(
          [b('Easy to say'), ': letters only.'],
          [b('Easy to read'), ': no look-alike characters (l, 1, O, 0).'],
          [b('All characters'), ': letters, digits and symbols, as ticked.'],
          [b('Passphrase'), ': random words, easy to remember and type.'],
        ),
        p('Length goes from 8 to 99 characters. The history only shows passwords you copied or used since the last unlock, and it is erased when the vault locks.'),
        p('When you create the vault or change the master password, "Generate a master password" suggests a 6-word passphrase that meets the requirements. Write it down before you continue.'),
      ],
    },
    {
      id: 'rollback',
      title: 'The "vault data does not match" warning',
      body: [
        p('Every item carries a hidden version number inside its encrypted data, and the vault has an encrypted record of all items and their versions. The server can neither read nor forge them. Each device also remembers the newest vault version it has seen.'),
        p('If the server (or someone who compromised it) returns an old copy of the vault, restores a deleted item, swaps a password for its old value or hides an item, the app notices and shows the warning. Changes are blocked until you decide.'),
        ul(
          [b('You did nothing unusual?'), ' Do not accept. Export a backup, lock the vault and tell the server operator.'],
          [b('The operator restored a backup'), ', or you restored one? Then it is expected: press "Accept the current state" (asks for a passkey confirmation).'],
        ),
        note('The warning does not mean someone read your data: it stays encrypted. It means you may be getting an old version of it.'),
      ],
    },
    {
      id: 'backup',
      title: 'Backup and import',
      body: [
        ul(
          [b('Encrypted export'), ' (Settings → Backup): a JSON file that opens only with the master password active at export time.'],
          [b('Import'), ': a VaultOTP backup, a text file of otpauth:// links, or the Google Authenticator export (otpauth-migration://). Duplicates are skipped.'],
          [b('Adding an account'), ': camera, QR image, pasted link or typing the secret.'],
        ),
        freeTier ? p(`The free account is limited to ${entryLimit} codes; on import, anything over the limit is not added.`) : null,
      ],
    },
    freeTier && {
      id: 'limit',
      title: `The ${entryLimit}-code limit`,
      body: [
        p(`The free account includes ${entryLimit} 2FA codes. Delete a code you no longer use to make room for another.`),
        p('For unlimited codes, VaultOTP is open-source and you can host it on your own server.'),
      ],
    },
    {
      id: 'updates',
      title: 'Version, updates and code verification',
      body: [
        p('This server runs VaultOTP ', b(version ? `v${version}` : '?'), '. Official versions are published, signed, on ', source ? h('a', { href: `${source}/releases`, target: '_blank', rel: 'noopener noreferrer' }, 'GitHub') : 'GitHub', '; what changed is in the CHANGELOG.'),
        p('The ', b('VaultOTP Verify'), ' browser extension checks on every visit that the page is exactly an official signed release, and warns you before you type the master password if it is not.'),
        privateMode ? p('Administrator: update from the server with ', h('code', {}, 'deploy/update.sh latest private'), ' (automatic backup, build verified against the signature, live check). Details in docs/UPDATING.md.') : null,
      ],
    },
    {
      id: 'tips',
      title: 'Recommendations',
      body: [
        ul(
          'An emergency key, kept offline.',
          'At least two passkeys (for example a phone + a hardware key).',
          'Master password: a phrase of 4–5 words, used only here, written down offline.',
          'An encrypted backup after every new account you add.',
          'Before deleting a code or the account, disable 2FA on that service or move the code elsewhere.',
        ),
      ],
    },
  ],
};

/**
 * @param {{ onBack: () => void, open?: string, status: object, footer?: () => Node }} opts
 */
export function viewHelp({ onBack, open, status, footer }) {
  const ctx = {
    entryLimit: status.entryLimit,
    freeTier: status.entryLimit < 1000,
    privateMode: status.registration === 'token',
    passwordLimit: status.passwordLimit,
    version: status.version,
    source: status.links?.source,
  };
  const list = (CONTENT[getLang()] || CONTENT.en)(ctx).filter(Boolean);
  const items = list.map((s) => h('details', { class: 'help-item', id: `help-${s.id}`, open: s.id === open },
    h('summary', {}, s.title),
    h('div', { class: 'help-body' }, s.body),
  ));
  const security = status.links?.source
    ? p(getLang() === 'ro' ? 'Ai găsit o problemă de securitate? Vezi ' : 'Found a security issue? See the ',
      h('a', { href: `${status.links.source}/blob/main/SECURITY.md`, target: '_blank', rel: 'noopener noreferrer' }, getLang() === 'ro' ? 'politica de securitate' : 'security policy'), '.')
    : null;
  mount(h('div', { class: 'settings help' },
    h('header', { class: 'topbar' },
      h('button', { type: 'button', class: 'ghost iconbtn', 'aria-label': t('common.back'), title: t('common.back'), onclick: onBack }, icon('back'), h('span', { class: 'lbl' }, t('common.back'))),
      h('h1', {}, t('common.help')),
    ),
    h('section', { class: 'card stack' }, items),
    security ? h('section', { class: 'card stack' }, security) : null,
    footer ? footer() : null,
  ));
  if (open) document.getElementById(`help-${open}`)?.scrollIntoView({ block: 'start' });
}
