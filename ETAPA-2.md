# CodeQuest DarkVeb — etapa 2: autentificare și profil

Patch pentru proiectul existent, NU un proiect Gradle independent. Presupune că ai copiat etapa 1 (server/database.py, server/schema.sql și tests/test_database.py). Nu înlocuiește schema sau baza de date deja creată. Păstrează codul demo local și adaugă un ecran online separat. Nu migrează automat conturi locale.

## Instalare (Windows)

1. Fă un commit al modificărilor existente, inclusiv server/schema.sql și server/database.py, dar nu server.db.
2. Copiază folderele `app` și `server` din acest ZIP în rădăcina CodeQuest_DarkVeb, lângă build.gradle, îmbinând folderele. Acceptă înlocuirea AndroidManifest.xml și server/.gitignore (verifică dacă ai modificări proprii). Nu șterge restul fișierelor.
3. Deschide terminalul PowerShell din Android Studio. Python 3.10+ trebuie instalat.

```powershell
cd server
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
```

Nu este necesar să activezi mediul virtual în PowerShell. Lasă terminalul serverului deschis cât testezi aplicația. Serverul creează `server.db` dacă nu există și păstrează baza existentă; generează `jwt.key` local. Nu publica fișierul cheii sau baza de date. Nu modifica schema pe un DB existent fără migrare.

4. În browser: http://127.0.0.1:8000/docs . Poți testa înregistrarea, logarea și profilul. Pentru endpoint-uri protejate apasă Authorize și introdu doar access_token (fără prefixul Bearer).
5. Gradle Sync în Android Studio, Run pe emulator. În câmpul adresă lasă `http://10.0.2.2:8000`. Creează un cont nou, completează profilul, salvează și deloghează-te. Creează un alt cont, completează departamentul/funcția, apoi testează filtrarea. Conturile vechi din demo sunt locale și nu există automat în SQLite pe laptop.

## Telefon fizic: HTTPS în rețeaua locală

Pentru testare fizică folosește un certificat de dezvoltare, nu dezactiva validarea certificatelor. HTTP este permis doar către adresa specială a emulatorului în debug; în release este blocat. Folosește doar conturi de test în dezvoltare.

1. Oprește serverul HTTP cu Ctrl+C. Află IPv4-ul laptopului prin `ipconfig` (adaptorul Wi-Fi conectat). Telefonul și laptopul trebuie să fie în aceeași rețea, fără izolarea clienților.
2. Exemplu pentru IP 192.168.1.15 (înlocuiește cu IP-ul real):

```powershell
.\.venv\Scripts\python.exe create_tls.py --ip 192.168.1.15
.\.venv\Scripts\python.exe -m uvicorn main:app --host 0.0.0.0 --port 8443 --ssl-keyfile tls/server.key --ssl-certfile tls/server.pem
```

3. Copiază **doar** `server/tls/ca.crt` pe telefon. Din setările Android caută „Instalare certificat CA” și instalează certificatul. Denumirile meniurilor variază. Aplicația debug permite certificate CA instalate de utilizator; release nu face acest lucru. Nu instala pe telefon cheile private. Elimină certificatul CA de test după demonstrație. Dacă se schimbă IP-ul, generează un CA nou (mută folderul tls vechi), reinstalează certificatul și repornește serverul.
4. Permite portul 8443 în Windows Firewall doar pentru rețeaua privată de test. Nu deschide portul către internet. În aplicație introdu `https://192.168.1.15:8443` (IP-ul real). În cazul unei erori TLS, verifică certificatul și IP-ul; nu ignora validarea.

## Endpoint-uri

| Metodă | Rută | Protejată |
|---|---|---|
| GET | /health | nu |
| POST | /auth/register | nu |
| POST | /auth/login | nu |
| POST | /auth/refresh | refresh token |
| POST | /auth/logout | JWT |
| GET | /profile | JWT |
| PATCH / PUT | /profile | JWT |
| GET | /departments | JWT |
| GET | /roles | JWT |
| GET | /users?department_id=1&role_id=1 | JWT |

JWT HS256 expiră în 15 minute; refresh token aleator, hash SHA-256 în SQLite, expirare 7 zile și rotație la fiecare reînnoire. Revocarea sesiunii invalidează și JWT-ul vechi. Parolele sunt hash-uite Argon2id. Profilele expun numai date de director, nu hash-uri sau sesiuni; filtrarea exclude utilizatorul curent și agentul inactiv. Audit central pentru REGISTER, LOGIN, PROFILE_UPDATED, LOGOUT. Funcția profesională nu acordă drepturi administrative.

## Limite asumate

- Interfața online este doar autentificare, profil și director; task-urile rămân în demo local separat. Bug-ul de status din demo nu este corectat de acest patch; logica centrală din etapa 1 este deja testată, dar nu este conectată la UI.
- Sesiunea Android este doar în memorie, cu reautentificare după terminarea procesului; refresh-ul automat funcționează cât timp procesul rămâne activ. Nu este încă implementat cache-ul Room online.
- HTTP în emulator este strict o cale de dezvoltare locală, NU dovadă de comunicație securizată. Pentru barem demonstrează HTTPS. TLS local nu reprezintă E2EE.
- Nu există încă AES efectiv pentru task-uri, endpoint-uri de task, grupuri sau notificări în Android; nici AI. Nu există rate limiting, verificare email sau recuperare parolă; înainte de producție trebuie adăugate.
- Backendul a fost testat automat. Nu s-a compilat aplicația Android în această sesiune; rulează Gradle Sync și testează pe dispozitivul tău.

## GitHub

Din rădăcina proiectului (după ce ai oprit serverul dacă e cazul):

```powershell
git status
git add app/src/main/AndroidManifest.xml app/src/main/java/com/example/hacksie/ApiClient.java app/src/main/java/com/example/hacksie/OnlineLoginActivity.java app/src/main/java/com/example/hacksie/ProfileActivity.java app/src/debug/ server/ ETAPA-2.md
git status
git commit -m "Add FastAPI authentication, JWT sessions and Android profiles"
git push origin main
```

Nu urca server.db, jwt.key, tls/, .venv/ sau date de cont. Verifică lista `git status` înainte de commit. Dacă baza fusese deja urmărită de Git, .gitignore nu o elimină automat.
