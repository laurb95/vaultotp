# Cum este testată securitatea VaultOTP

[English](SECURITY_TESTING.md)

Un rezumat pentru utilizatori: ce fel de verificări rulează și cât de des. Intenționat
nu intrăm în detalii tehnice despre atacuri.

## Pe scurt

- Fiecare modificare a codului trece automat prin **peste 130 de teste** automate
  (unitare, API și de securitate) și prin **4 suite end-to-end** rulate într-un browser
  Chrome real, cu un passkey simulat.
- Fiecare versiune publicată este construită, testată și **semnată** automat; o versiune
  care nu trece toate testele nu poate fi publicată.
- Pe lângă testele automate, aplicația a trecut printr-un **test de penetrare** cu acces
  la cod (white-box). Toate problemele găsite au fost corectate și au primit teste care
  împiedică reapariția lor.

## Ce acoperă testele

| Zonă | Ce verificăm, pe scurt |
|---|---|
| Criptare | Că datele sunt criptate în browser cu algoritmi standard, că serverul nu primește niciodată parola master sau date în clar și că datele modificate sunt respinse |
| Autentificare | Că doar passkey-urile valide, cu verificarea utilizatorului, deschid contul, iar sesiunile expiră corect |
| Separarea conturilor | Că niciun cont nu poate citi, modifica sau șterge datele altui cont |
| Acțiuni sensibile | Că operațiile importante cer o confirmare recentă cu passkey |
| Atacuri din browser | Că pagina nu poate fi deturnată prin conținut introdus de utilizator, prin alte site-uri sau prin încadrare în alte pagini |
| Integritatea datelor | Că o copie veche sau modificată a seifului, servită de server, este detectată |
| Integritatea codului | Că orice modificare a codului servit este detectată de verificatorul din linia de comandă și de extensia de browser |
| Limite și abuz | Că limitele planului gratuit și limitările de rată nu pot fi ocolite |
| Date stocate | Că în baza de date și în browser nu rămân date în clar |
| Dependențe | Că bibliotecile folosite nu au vulnerabilități cunoscute (verificare automată la fiecare build) |

## Ce nu acoperă

Testele nu pot proteja un dispozitiv deja compromis (de exemplu, cu un program care
înregistrează tastele) și nu înlocuiesc un audit extern independent. Riscurile rămase
sunt descrise deschis în ghidul de utilizare și în documentația proiectului.

## Raportarea unei probleme de securitate

Scrie la [contact@bbutech.ro](mailto:contact@bbutech.ro) (vezi și
[SECURITY.md](../SECURITY.md)). Te rugăm să nu publici detalii înainte să putem corecta
problema.
