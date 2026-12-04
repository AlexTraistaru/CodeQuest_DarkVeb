# CodeQuest DarkVeb — Server API (Stage 4: HTTPS + JWT + AES-256-GCM + ML-KEM KEK)

Server FastAPI + SQLite cu arhitectură **Zero-Knowledge End-to-End Post-Cuantică (E2EE)**:
- **HTTPS (TLS):** `create_tls.py` generează CA local (`tls/ca.crt`) și certificat de server (`tls/server.pem`, `tls/server.key`); `run_https.py` pornește Uvicorn pe portul `8443`.
- **JWT + Argon2id:** Autentificare prin access token HS256 (15 min) + refresh token rotativ (7 zile) și revocare de sesiuni.
- **AES-256-GCM + Plic ML-KEM-768 / ML-KEM-1024 (FIPS 203):**
  1. Dispozitivul 1 criptează payload-ul task-ului o singură dată cu un `DEK` aleatoriu (32 octeți), `nonce` (12 octeți) și `AAD = "{task_id}:v{key_version}"`.
  2. Pentru fiecare participant (creator + asignați/delegați), Dispozitivul 1 încapsulează prin **ML-KEM** cheia publică a destinatarului obținând `(shared_secret [32B], kem_ct)`, derivă `KEK = HKDF-SHA256(shared_secret, info="dek-wrap:{task_id}:{user_id}:v{key_version}")`, criptează `DEK` prin `AES-256-GCM(KEK, dek_nonce [12B], DEK, aad="{task_id}:{user_id}:v{key_version}" || kem_ct)` și împachetează plicul binar `kem_ct || dek_nonce || wrapped_dek` (**1.148 B** pentru ML-KEM-768 sau **1.628 B** pentru ML-KEM-1024).
  3. Serverul validează cheile publice X.509 SPKI DER (1.206 B / 1.590 B) și dimensiunile plicurilor, dar nu deține chei private și nu decriptează niciodată datele.
- **Audit imutabil:** Tabela `audit_logs` are triggere SQLite care interzic `UPDATE` și `DELETE` și înregistrează autentificările, actualizările cheilor publice, citirile, delegările și încercările neautorizate (`TASK_ACCESS_DENIED`).

## Instalare și pornire (HTTPS)

```powershell
cd server
pip install -r requirements.txt
python database.py
python create_tls.py --ip 192.168.1.100
python run_https.py
```

Instalează **doar** `tls/ca.crt` pe telefonul de test Android. Nu pune niciodată `tls/`, `jwt.key` sau `server.db` în Git.

## Rulare teste

```powershell
python -m unittest discover -s tests -v
```

## Endpoint-uri principale

| Metodă & Rută | Rol |
|---|---|
| `POST /auth/register`, `/auth/login`, `/auth/refresh`, `/auth/logout` | Autentificare Argon2id + JWT + sesiuni rotative (opțional `public_key_b64` ML-KEM la register) |
| `PUT /profile/public-key` | Încărcare cheie publică ML-KEM-768 / ML-KEM-1024 (X.509 DER Base64) + amprentă SHA-256 |
| `GET /users/{id}/public-key` | Preluare `algorithm`, `public_key_b64` și `public_key_fingerprint` ale destinatarului |
| `POST /tasks` | Salvare task criptat AES-256-GCM + plic ML-KEM `creator_wrapped_dek_b64` + până la 3 `initial_assignees` |
| `GET /tasks`, `GET /tasks/{id}` | Returnare ciphertext + **exclusiv** plicul `wrapped_dek_b64` al solicitantului autorizat |
| `POST /tasks/{id}/delegate` | Delegare către alt utilizator/agent cu un plic ML-KEM proaspăt creat local |
| `POST /tasks/{id}/complete` | Finalizare subarbore și propagare automată spre rădăcină |
| `GET /tasks/{id}/audit` | Istoricul imutabil al acțiunilor pe task (doar pentru participanți) |
| `GET /notifications`, `POST /notifications/{id}/read` | Notificări `TASK_ASSIGNED`, `ASSIGNMENT_PROGRESS`, `TASK_COMPLETED` |

## Contract criptografic pentru Android Studio (Kotlin + Bouncy Castle)

Parametrii compatibili 100% între Android (`org.bouncycastle:bcprov-jdk18on`) și `e2ee_client.py` (`cryptography>=48.0.0`):
- **Cheie publică ML-KEM-768:** X.509 SubjectPublicKeyInfo DER (`publicKey.encoded`, 1.206 B) în Base64 `NO_WRAP`.
- **Încapsulare / Decapsulare ML-KEM:** `KeyGenerator.getInstance("ML-KEM", "BC")` cu `KEMGenerateSpec.Builder(pubKey, "AES", 256).withNoKdf().build()` și `KEMExtractSpec.Builder(privKey, kemCt, "AES", 256).withNoKdf().build()`.
- **Derivare KEK:** `HKDF-SHA256` (`salt = null`, `info = "dek-wrap:$taskId:$userId:v$keyVersion"` în UTF-8, lungime 32 B).
- **Împachetare DEK:** `AES/GCM/NoPadding`, `dekNonce` 12 B, tag 128 biți, `AAD = "$taskId:$userId:v$keyVersion".toByteArray(UTF_8) + kemCt`.
- **Plic binar (`wrapped_dek_b64`):** `Base64(kemCt || dekNonce || wrappedDekWithTag)` — 1.148 B (ML-KEM-768) sau 1.628 B (ML-KEM-1024).
- **Payload task:** `AES/GCM/NoPadding`, `DEK` 32 B, `nonce` 12 B, tag 128 biți, `AAD = "$taskId:v$keyVersion"`, plaintext JSON `{"title":"...","description":"...","metadata":{}}`.

## Actualizare v0.4.1

Schema 4 adaugă câmpuri pentru audit, numele actorilor în notificări și arhivarea grupurilor, păstrând formatul ML-KEM din schema 3. Android Java folosește implementarea lightweight Bouncy Castle 1.80 (nu este necesară înregistrarea providerului BC global). Vezi `../ACTUALIZARE-v4.1.md` pentru instalare, compatibilitate și limitări. Endpoint-uri suplimentare: `POST /profile/password`, `POST /profile/delete`, `GET /logs`, `GET /sync`, `PUT/DELETE /tasks/{id}`, `GET/POST /groups`, `GET/POST /groups/{id}/members`, `DELETE /groups/{id}/members/{member_id}`, `DELETE /groups/{id}`. Filtrele nealese se omit din `/users`.
