# CodeQuest DarkVeb — HackSie v0.3

Proiect Android Java + Room, cu server FastAPI + SQLite. Interfata principala este lista de task-uri online; profilul, grupurile, notificarile si istoricul sunt sectiuni secundare. Nu exista Firebase sau mod demo separat.

## Actualizarea proiectului existent (Windows)

1. Opreste serverul (Ctrl+C), inchide Android Studio, verifica `git status` si salveaza/commiteaza munca proprie. Daca lucrezi cu colegi, preia schimbarile lor si rezolva eventualele conflicte inainte de actualizare.
2. Fa o copie de siguranta a folderului existent, inclusiv `.git`, `server/server.db` si fisierele `-wal`/`-shm` daca exista, `server/jwt.key`, `server/tls` (serverul trebuie oprit). Nu urca backup-ul pe GitHub.
3. Dezarhiveaza versiunea noua intr-un folder separat. Ruleaza `UPDATE-EXISTING.bat` de acolo. Introdu calea proiectului existent (fara ghilimele). Scriptul copiaza fisierele sursa, pastreaza datele si istoricul Git, elimina sase clase demo vechi si salveaza fisierele suprascrise intr-un folder backup alaturat. Verifica modificarile colegilor inainte sa accepti.
4. Deschide proiectul existent in Android Studio. Daca wrapper-ul exista deja, nu trebuie reinstalat. Pentru o instalare noua, ruleaza `START-WINDOWS.bat` (descarca wrapper Gradle 8.13 din sursa oficiala). Android SDK 36 si JDK 17+ sunt necesare.
5. Gradle Sync, apoi Run. ID aplicatie: `com.example.hacksie`.

Alternativ: deschide folderul nou direct, dupa START-WINDOWS.bat. Aceasta varianta porneste cu baza centrala noua; nu include `.git`, baze de date, certificate sau secrete. Nu suprascrie orbește folderul vechi.

## Serverul — din terminalul Android Studio (PowerShell)

```powershell
cd server
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000
```

Daca `.venv` exista, sari peste crearea ei. Browser: `http://127.0.0.1:8000/docs`. In emulator, la autentificare, foloseste `http://10.0.2.2:8000` (doar pentru dezvoltare debug; HTTP nu cripteaza transportul).

### Telefon fizic / HTTPS

- Conecteaza telefonul si laptopul la acelasi Wi-Fi. Afla IP-ul laptopului cu `ipconfig`.
- Opreste serverul HTTP. Daca nu ai deja certificate valabile pentru IP, ruleaza ` .\.venv\Scripts\python.exe create_tls.py --ip IP_LAPTOP`. Daca directorul tls exista, nu il suprascrie fara backup; daca IP-ul s-a schimbat, muta directorul vechi si genereaza certificate noi.
- Ruleaza `.\.venv\Scripts\python.exe run_https.py` (port 8443). Permite conexiunile pe reteaua privata in Windows Firewall.
- Copiaza doar `server/tls/ca.crt` pe telefon si instaleaza-l ca certificat CA de test. Build-ul debug are configurare pentru CA de utilizator; release foloseste trust store normal. Nu dezactiva validarea TLS.
- Adresa din aplicatie: `https://IP_LAPTOP:8443`. Pentru emulator cu TLS se poate folosi `https://10.0.2.2:8443` daca CA este instalat in emulator.

## Demo recomandat

Creeaza patru conturi X, Y, Z, T (parola poate avea un singur caracter; doar campul nevid si limita tehnica de 256 sunt validate). Foloseste aceeasi adresa de server pentru acelasi cont. Fiecare destinatar trebuie sa se fi autentificat o data pentru a avea cheie publica RSA. Conturile pot fi testate succesiv pe acelasi emulator sau separat pe dispozitive diferite.

1. X creeaza task-ul, alege departament/functie si asigneaza catre Y.
2. Y intra in contul lui, deleaga acelasi task catre Z si T (doua operatii distincte). Serverul limiteaza la trei legaturi totale per task, fara destinatari repetati.
3. Z finalizeaza; T ramane in lucru. Dupa finalizarea T, Y si X se finalizeaza automat. Daca Y apasa manual finalizat, doar ramura lui este inchisa; daca X apasa manual, intregul arbore este inchis.
4. Verifica notificarile si istoricul, editeaza/sterge un task din contul creatorului. Creeaza un grup; liderul poate adauga membri. Delegarea unui task catre grup se face catre lider, care il poate delega mai departe.
5. Inchide serverul cu aplicatia deja sincronizata. Task-urile raman consultabile local; editarile necesita server. Porneste serverul si reincarca. Room se sincronizeaza la pornire/revenire, dupa mutatii si periodic (15 secunde cat timp pagina task-uri este activa).

## Date si criptare

- SQLite central: schema din arhiva server_e2ee, migrare v1->v2; conturi, departamente, roluri, task-uri, asignari, grupuri, notificari, audit, sesiuni. ID 0 este agent rezervat, inactiv.
- Room: `codequest-cache-v3.db`, un snapshot per cont/adresa de server (task-uri, profil, notificari si arbore) plus audit local; continutul snapshot-ului este criptat suplimentar cu AES-GCM si cheie Android Keystore. Serverul este sursa de adevar. Snapshot-ul complet inlocuieste cache-ul vechi, inclusiv la stergerea task-urilor. Delogarea sterge cache-ul si sesiunea, nu cheile RSA.
- E2EE: AES-256-GCM cu nonce aleator de 12 octeti si AAD `task_id:vkey_version`, cheie AES aleatoare per task; RSA-3072 OAEP SHA-256/MGF1-SHA1 pentru impachetarea cheii. Compatibil cu `e2ee_client.py` din arhiva. Cheile RSA software sunt generate local, salvate criptat cu cheia AES din Android Keystore. Titlul si descrierea nu sunt trimise in clar pe server. Termenul, statusurile, participantii si metadatele sunt vizibile serverului. Editarea foloseste aceeasi cheie cu nonce nou si verifica revision. Serverul blocheaza inlocuirea cheilor publice. Clientul retine amprenta la prima utilizare (TOFU); compararea independenta a amprentelor este necesara pentru apararea contra unui server rau-intentionat la prima utilizare. Nu exista semnaturi digitale ale autorului.
- JWT access 15 minute, refresh rotativ 7 zile; sesiunea este salvata criptat local. Parole Argon2id. Parolele scurte sunt o relaxare pentru demo, nu politica recomandata in productie.
- Un cont este legat de dispozitiv si adresa serverului la prima generare a cheii. Nu exista recuperare/export chei; nu dezinstala aplicatia, nu sterge datele Android si nu schimba adresa serverului dupa ce ai creat task-uri criptate. Daca ai folosit clienti Python E2EE anterior, cheile lor private nu se importa automat. Task-urile vechi locale sau task-urile centrale fara wrapped_dek nu sunt convertite automat la E2EE.

## Stadiu si limitari

Au fost rulate 16 teste Python (autentificare, delegare, criptografie intre clienti Python, editare/stergere, grupuri, sincronizare). Sintaxa Java si XML au fost verificate; nu s-a putut rula Android SDK/Gradle sau emulatorul in mediul de generare. Testarea reala Android-Python si TLS pe telefon este necesara. Notificarile sunt in-app/polling, nu push cand aplicatia este inchisa. Grupurile se asigneaza liderului, nu automat tuturor membrilor. Subtask-urile distincte din bonus, iOS si agent AI nu sunt implementate. Nu este un audit criptografic independent si nu garantam punctajul juriului.

## GitHub

Din radacina proiectului existent: `git status`, `git add -A`, `git status`, `git commit -m "Integrate online tasks, hierarchical completion and encrypted cache"`, `git pull --rebase origin main`, `git push origin main`. Nu folosi force push. Nu urca baze de date, secrete, chei TLS, .venv sau build. Daca apare conflict opreste-te si rezolva inainte de push.
