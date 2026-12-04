# HackSie Android — MVP local (v0.1)

Aplicație Android Java, Material și Room. Nu folosește Firebase, API key sau server. Pachetul `com.example.hacksie` este diferit de versiunea veche, astfel încât instalarea nu o suprascrie.

## Pornire pe Windows
1. Extrage arhiva. Rulează `START-WINDOWS.bat` pentru a prelua wrapper-ul Gradle oficial 8.13 (necesită internet). Alternativ, copiază `gradlew`, `gradlew.bat` și `gradle/wrapper/gradle-wrapper.jar` din proiectul SIE-2025 anterior (același Gradle 8.13).
2. Android Studio > File > Open > selectează folderul HackSie-Android (cel cu settings.gradle).
3. Folosește Gradle JDK 17 (sau JDK-ul integrat compatibil), Android SDK 36. Sync Project with Gradle Files. Rulează app pe telefon/emulator Android 12+.
4. Creează cont cu un email și o parolă de minimum 8 caractere. Nu trebuie ca email-ul să existe în realitate.

## Demonstrație delegare
Creează patru conturi locale (delogare între ele): x@example.com, y@example.com, z@example.com, t@example.com. Intră în X, creează task, deleagă către Y. Delogare, intră în Y și deleagă același task către Z și T. Arborele de pe card va afișa X → Y, Y → Z, Y → T. Limita este 3 legături totale, fără destinatari repetați sau cicluri. Toate conturile sunt pe același dispozitiv; nu există sincronizare între telefoane.

## Ce este inclus
- Înregistrare, autentificare și delogare locală; parole hash-uite cu PBKDF2-HMAC-SHA256, salt individual; sesiune locală.
- Light/Dark persistent, task-uri cu titlu, descriere, termen, finalizare, editare/ștergere de către creator.
- Room: accounts, tasks, delegations. Fiecare utilizator vede task-urile create sau primite. Graficul este desenat de FlowView.

## Limitări
MVP demonstrativ: fără server, HTTPS, sincronizare, grupuri, notificări, audit, criptare E2EE, Kyber/Dilithium sau subtask-uri. Datele task-urilor din SQLite nu sunt criptate. Finalizarea de către un participant marchează întregul task ca finalizat. Interogările Room sunt sincrone pentru simplitate; într-o versiune reală trebuie mutate pe thread de fundal. Sesiunea locală nu este un mecanism de autentificare pentru producție. Nu a fost compilat pe Android SDK în mediul de generare.

## Versionare
Adaugă folderul HackSie-Android în repository, fără a înlocui proiectul vechi. Include wrapper-ul Gradle după setup, dar nu include local.properties, .idea, build, .gradle sau chei private. Vezi .gitignore.
