"""Stage 4: Authentication, ML-KEM-768/1024 public keys, and E2EE (AES-256-GCM + ML-KEM KEK) tasks."""
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
import os
import re
import secrets
import sqlite3
import uuid
import jwt
from fastapi import FastAPI, Depends, HTTPException, Query, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator, ConfigDict
from database import (
    connect,
    initialize,
    transaction,
    audit,
    now,
    set_public_key,
    create_task,
    delegate,
    complete,
    get_task_for_user,
    list_tasks_for_user,
)
from security import (
    PASSWORDS,
    verify_password,
    secret_for,
    utcnow,
    refresh_hash,
    access_token,
    decode_access,
    ACCESS_MINUTES,
    REFRESH_DAYS,
    AES_GCM_NONCE_LEN,
    AES_GCM_MIN_CIPHERTEXT_LEN,
    MAX_PAYLOAD_CIPHERTEXT_LEN,
    decode_b64_strict,
    encode_b64,
    mlkem_algorithm_from_der,
    validate_mlkem_public_key_b64,
    validate_mlkem_envelope_b64,
)

HERE = Path(__file__).resolve().parent
bearer = HTTPBearer(auto_error=False)
EMAIL = re.compile(r'^[^\s@]+@[^\s@]+\.[^\s@]+$')
PROFILE_SQL = """SELECT u.id,u.name,u.email,u.department_id,u.job_role_id,
 d.name AS department,r.name AS job_role,
 u.public_key_der,
 u.public_key_fingerprint,
 CASE WHEN u.public_key_der IS NOT NULL THEN 1 ELSE 0 END AS has_public_key
 FROM users u
 LEFT JOIN departments d ON d.id=u.department_id
 LEFT JOIN job_roles r ON r.id=u.job_role_id"""


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


class Login(StrictModel):
    email: str = Field(max_length=254)
    password: str = Field(min_length=1, max_length=256)

    @field_validator('email')
    @classmethod
    def email_valid(cls, v):
        v = v.strip().lower()
        if not EMAIL.fullmatch(v):
            raise ValueError('Email invalid')
        return v


class Register(Login):
    name: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=256)
    public_key_b64: str | None = Field(default=None, min_length=1600, max_length=2200)

    @field_validator('name')
    @classmethod
    def name_valid(cls, v):
        if not v.strip():
            raise ValueError('Nume obligatoriu')
        return v.strip()


class ProfileUpdate(StrictModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    department_id: int | None = Field(default=None, ge=1)
    job_role_id: int | None = Field(default=None, ge=1)

    @field_validator('name')
    @classmethod
    def name_valid(cls, v):
        if v is None or not v.strip():
            raise ValueError('Nume obligatoriu')
        return v.strip()


class PasswordChange(StrictModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)


class AccountDelete(StrictModel):
    password: str = Field(min_length=1, max_length=256)


class PublicKeyUpdate(StrictModel):
    public_key_b64: str = Field(min_length=1600, max_length=2200)


class Refresh(StrictModel):
    refresh_token: str = Field(min_length=32, max_length=512)


class InitialAssignee(StrictModel):
    group_id: str | None = None
    user_id: int = Field(ge=1)
    wrapped_dek_b64: str = Field(min_length=1532, max_length=2176)


class TaskCreate(StrictModel):
    # UUIDv4 is required because task_id is cryptographically bound into AES-GCM AAD and HKDF info
    id: str = Field(min_length=36, max_length=36)
    payload_ciphertext_b64: str = Field(min_length=20, max_length=400000)
    nonce_b64: str = Field(min_length=16, max_length=24)
    key_version: int = Field(default=1, ge=1, le=1000)
    deadline: str = Field(min_length=8, max_length=40)
    creator_wrapped_dek_b64: str = Field(min_length=1532, max_length=2176)
    department_id: int | None = Field(default=None, ge=1)
    role_id: int | None = Field(default=None, ge=1)
    initial_assignees: list[InitialAssignee] = Field(default_factory=list, max_length=3)

    @field_validator('id')
    @classmethod
    def uuid_valid(cls, v):
        return str(uuid.UUID(v))

    @field_validator('deadline')
    @classmethod
    def deadline_valid(cls, v):
        v = v.strip()
        if not v:
            raise ValueError('Deadline obligatoriu')
        return v


class TaskEdit(StrictModel):
    payload_ciphertext_b64: str = Field(max_length=400000)
    nonce_b64: str
    deadline: str = Field(min_length=8, max_length=40)
    revision: int = Field(ge=1)


class GroupCreate(StrictModel):
    name: str = Field(min_length=1, max_length=100)


class GroupMember(StrictModel):
    user_id: int = Field(ge=1)


class TaskDelegate(StrictModel):
    group_id: str | None = None
    recipient_id: int = Field(ge=1)
    wrapped_dek_b64: str = Field(min_length=1532, max_length=2176)


def _format_profile_row(row) -> dict:
    d = dict(row)
    pub_der = d.pop('public_key_der', None)
    d['has_public_key'] = bool(d['has_public_key'])
    d['public_key_algorithm'] = mlkem_algorithm_from_der(pub_der) if pub_der is not None else None
    return d


def _serialize_task(row: dict, participants: list[dict] | None = None) -> dict:
    data = {
        'id': row['id'],
        'creator_id': row['creator_id'],
        'my_user_id': row['my_user_id'],
        'payload_ciphertext_b64': encode_b64(row['payload_ciphertext']),
        'nonce_b64': encode_b64(row['nonce']),
        'key_version': row['key_version'],
        'wrapped_dek_b64': encode_b64(row['my_wrapped_dek']),
        'deadline': row['deadline'],
        'revision': row['revision'],
        'required_department_id': row['required_department_id'],
        'required_role_id': row['required_role_id'],
        'task_status': row['task_status'],
        'my_assignment_id': row['my_assignment_id'],
        'my_parent_id': row['my_parent_id'],
        'my_status': row['my_status'],
        'created_at': row['created_at'],
        'updated_at': row['updated_at'],
    }
    if participants is not None:
        data['participants'] = participants
    return data


def make_app(db_path=None, jwt_secret=None):
    db_path = Path(db_path or os.getenv('CODEQUEST_DB', str(HERE / 'server.db')))

    @asynccontextmanager
    async def lifespan(app):
        db = connect(db_path)
        try:
            initialize(db)
        finally:
            db.close()
        app.state.jwt_secret = jwt_secret or secret_for(HERE / 'jwt.key')
        yield

    app = FastAPI(title='CodeQuest DarkVeb API (E2EE ML-KEM)', version='0.4.1', lifespan=lifespan)

    @app.middleware('http')
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Cache-Control'] = 'no-store'
        if request.url.scheme == 'https':
            response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, exc):
        # Never echo passwords, tokens, keys or raw input in validation responses.
        return JSONResponse(status_code=422, content={'detail': 'Verifica datele introduse'})

    def get_db():
        # FastAPI may execute dependencies and handlers on different worker threads.
        db = sqlite3.connect(db_path, isolation_level=None, timeout=10, check_same_thread=False)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys=ON')
        try:
            yield db
        finally:
            db.close()

    def unauthorized():
        return HTTPException(401, 'Sesiune invalida sau expirata', headers={'WWW-Authenticate': 'Bearer'})

    def current(
        request: Request,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
        db=Depends(get_db),
    ):
        if not credentials:
            raise unauthorized()
        try:
            uid, sid = decode_access(request.app.state.jwt_secret, credentials.credentials)
        except (jwt.PyJWTError, ValueError, TypeError, OverflowError):
            raise unauthorized()
        if uid <= 0:
            raise unauthorized()
        row = db.execute(
            """SELECT s.id FROM sessions s JOIN users u ON u.id=s.user_id
               WHERE s.id=? AND s.user_id=? AND s.revoked_at IS NULL AND s.expires_at>?
                 AND u.active=1 AND u.kind='human'""",
            (sid, uid, utcnow().isoformat()),
        ).fetchone()
        if not row:
            raise unauthorized()
        return uid, sid

    def profile(db, uid):
        r = db.execute(PROFILE_SQL + ' WHERE u.id=?', (uid,)).fetchone()
        if not r:
            raise HTTPException(404, 'Profil inexistent')
        return _format_profile_row(r)

    def issue(db, request, uid, sid=None):
        sid = sid or str(uuid.uuid4())
        refresh = secrets.token_urlsafe(48)
        exp = (utcnow() + timedelta(days=REFRESH_DAYS)).isoformat()
        db.execute(
            'INSERT INTO sessions(id,user_id,refresh_token_hash,expires_at) VALUES(?,?,?,?)',
            (sid, uid, refresh_hash(refresh), exp),
        )
        return {
            'access_token': access_token(request.app.state.jwt_secret, uid, sid),
            'refresh_token': refresh,
            'token_type': 'bearer',
            'expires_in': ACCESS_MINUTES * 60,
            'user': profile(db, uid),
        }

    # ------------------------------------------------------------------
    # Health & Authentication
    # ------------------------------------------------------------------
    @app.get('/health')
    def health():
        return {'status': 'ok', 'version': '0.4.1', 'e2ee': 'AES-256-GCM+ML-KEM-KEK'}

    @app.post('/auth/register', status_code=201)
    def register(body: Register, request: Request, db=Depends(get_db)):
        pub_der = pub_fp = pub_ts = None
        if body.public_key_b64 is not None:
            try:
                pub_der, pub_fp, _ = validate_mlkem_public_key_b64(body.public_key_b64)
            except ValueError as exc:
                raise HTTPException(422, str(exc))
            pub_ts = now()

        encoded = PASSWORDS.hash(body.password)
        try:
            with transaction(db):
                uid = db.execute(
                    """INSERT INTO users(name,email,password_hash,public_key_der,public_key_fingerprint,public_key_updated_at)
                       VALUES(?,?,?,?,?,?)""",
                    (body.name, body.email, encoded, pub_der, pub_fp, pub_ts),
                ).lastrowid
                audit(db, uid, 'REGISTER', None)
                if pub_der is not None:
                    audit(db, uid, 'PUBLIC_KEY_UPDATED', None)
                result = issue(db, request, uid)
        except sqlite3.IntegrityError:
            raise HTTPException(409, 'Email deja folosit')
        return result

    @app.post('/auth/login')
    def login(body: Login, request: Request, db=Depends(get_db)):
        row = db.execute(
            "SELECT id,password_hash FROM users WHERE email=? AND active=1 AND kind='human'",
            (body.email,),
        ).fetchone()
        if not verify_password(body.password, row['password_hash'] if row else None) or row is None:
            with transaction(db):
                audit(db, row['id'] if row else None, 'LOGIN_FAILED', None)
            raise HTTPException(401, 'Email sau parola incorecta')
        with transaction(db):
            if PASSWORDS.check_needs_rehash(row['password_hash']):
                db.execute(
                    'UPDATE users SET password_hash=? WHERE id=? AND password_hash=?',
                    (PASSWORDS.hash(body.password), row['id'], row['password_hash']),
                )
            audit(db, row['id'], 'LOGIN', None)
            result = issue(db, request, row['id'])
        return result

    @app.post('/auth/refresh')
    def refresh(body: Refresh, request: Request, db=Depends(get_db)):
        with transaction(db):
            row = db.execute(
                """SELECT s.id,s.user_id FROM sessions s JOIN users u ON u.id=s.user_id
                   WHERE s.refresh_token_hash=? AND s.revoked_at IS NULL AND s.expires_at>?
                     AND u.active=1 AND u.kind='human'""",
                (refresh_hash(body.refresh_token), utcnow().isoformat()),
            ).fetchone()
            if not row:
                raise unauthorized()
            db.execute('UPDATE sessions SET revoked_at=? WHERE id=?', (now(), row['id']))
            result = issue(db, request, row['user_id'])
        return result

    @app.post('/auth/logout')
    def logout(identity=Depends(current), db=Depends(get_db)):
        uid, sid = identity
        with transaction(db):
            db.execute('UPDATE sessions SET revoked_at=? WHERE id=? AND revoked_at IS NULL', (now(), sid))
            audit(db, uid, 'LOGOUT', None)
        return {'ok': True}

    # ------------------------------------------------------------------
    # Profiles, Directory & ML-KEM Public Keys
    # ------------------------------------------------------------------
    @app.get('/profile')
    def get_profile(identity=Depends(current), db=Depends(get_db)):
        return profile(db, identity[0])

    @app.put('/profile', include_in_schema=False)  # Android HttpURLConnection compatibility
    @app.patch('/profile')
    def update_profile(body: ProfileUpdate, identity=Depends(current), db=Depends(get_db)):
        fields = body.model_dump(exclude_unset=True)
        uid = identity[0]
        if not fields:
            return profile(db, uid)
        with transaction(db):
            for field, table in [('department_id', 'departments'), ('job_role_id', 'job_roles')]:
                if (
                    field in fields
                    and fields[field] is not None
                    and not db.execute(f'SELECT 1 FROM {table} WHERE id=?', (fields[field],)).fetchone()
                ):
                    raise HTTPException(422, 'Departament sau functie inexistenta')
            db.execute(
                'UPDATE users SET ' + ','.join(f'{key}=?' for key in fields) + ',updated_at=? WHERE id=?',
                (*fields.values(), now(), uid),
            )
            audit(db, uid, 'PROFILE_UPDATED', None)
        return profile(db, uid)

    @app.post('/profile/password')
    def change_password(body: PasswordChange, identity=Depends(current), db=Depends(get_db)):
        uid, sid = identity
        with transaction(db):
            row = db.execute('SELECT password_hash FROM users WHERE id=? AND active=1', (uid,)).fetchone()
            if not row or not verify_password(body.current_password, row[0]):
                raise HTTPException(400, 'Parola actuala este incorecta')
            db.execute('UPDATE users SET password_hash=?,updated_at=? WHERE id=?', (PASSWORDS.hash(body.new_password),now(),uid))
            db.execute('UPDATE sessions SET revoked_at=? WHERE user_id=? AND id<>? AND revoked_at IS NULL',(now(),uid,sid))
            audit(db,uid,'PASSWORD_CHANGED',None)
        return {'ok':True}

    @app.post('/profile/delete')
    def delete_account(body: AccountDelete, identity=Depends(current), db=Depends(get_db)):
        uid=identity[0]
        with transaction(db):
            row=db.execute('SELECT password_hash FROM users WHERE id=? AND active=1',(uid,)).fetchone()
            if not row or not verify_password(body.password,row[0]):
                raise HTTPException(400,'Parola actuala este incorecta')
            if db.execute("SELECT 1 FROM assignments WHERE user_id=? AND status='in_progress'",(uid,)).fetchone():
                raise HTTPException(409,'Finalizeaza responsabilitatile active inainte de stergerea contului.')
            for g in db.execute("SELECT g.id,g.name FROM groups g JOIN group_members m ON m.group_id=g.id WHERE m.user_id=? AND m.membership_role='leader' AND g.archived_at IS NULL",(uid,)).fetchall():
                db.execute('UPDATE groups SET archived_at=? WHERE id=?',(now(),g['id']))
                audit(db,uid,'GROUP_DELETED',None,detail=g['name'])
            db.execute('DELETE FROM group_members WHERE user_id=?',(uid,))
            audit(db,uid,'ACCOUNT_DELETED',None)
            db.execute('UPDATE sessions SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL',(now(),uid))
            db.execute('DELETE FROM notifications WHERE user_id=?',(uid,))
            db.execute("UPDATE users SET active=0,name=?,email=?,password_hash=?,department_id=NULL,job_role_id=NULL,public_key_der=NULL,public_key_fingerprint=NULL,public_key_updated_at=NULL,updated_at=? WHERE id=?",('Cont sters #'+str(uid),uuid.uuid4().hex+'@deleted.invalid',PASSWORDS.hash(secrets.token_urlsafe(48)),now(),uid))
        return {'ok':True}

    @app.put('/profile/public-key')
    def upload_public_key(body: PublicKeyUpdate, identity=Depends(current), db=Depends(get_db)):
        uid = identity[0]
        try:
            canonical_der, fingerprint, alg = validate_mlkem_public_key_b64(body.public_key_b64)
        except ValueError as exc:
            raise HTTPException(422, str(exc))
        try:
            updated_at = set_public_key(db, uid, canonical_der, fingerprint)
        except ValueError as exc:
            raise HTTPException(409, str(exc))
        return {
            'user_id': uid,
            'algorithm': alg,
            'public_key_b64': encode_b64(canonical_der),
            'public_key_fingerprint': fingerprint,
            'public_key_updated_at': updated_at,
        }

    @app.get('/users/{user_id}/public-key')
    def get_user_public_key(user_id: int, identity=Depends(current), db=Depends(get_db)):
        row = db.execute(
            """SELECT id, name, kind, public_key_der, public_key_fingerprint, public_key_updated_at
               FROM users WHERE id=? AND active=1""",
            (user_id,),
        ).fetchone()
        if not row or row['public_key_der'] is None:
            raise HTTPException(404, 'Utilizator inexistent sau fara cheie publica ML-KEM inregistrata')
        return {
            'user_id': row['id'],
            'name': row['name'],
            'kind': row['kind'],
            'algorithm': mlkem_algorithm_from_der(row['public_key_der']),
            'public_key_b64': encode_b64(row['public_key_der']),
            'public_key_fingerprint': row['public_key_fingerprint'],
            'public_key_updated_at': row['public_key_updated_at'],
        }

    @app.get('/departments')
    def departments(identity=Depends(current), db=Depends(get_db)):
        return [dict(r) for r in db.execute('SELECT id,name FROM departments ORDER BY name')]

    @app.get('/roles')
    def roles(identity=Depends(current), db=Depends(get_db)):
        return [dict(r) for r in db.execute('SELECT id,name FROM job_roles ORDER BY name')]

    @app.get('/users')
    def users(
        department_id: int | None = Query(None, ge=1),
        role_id: int | None = Query(None, ge=1),
        limit: int = Query(100, ge=1, le=200),
        offset: int = Query(0, ge=0),
        identity=Depends(current),
        db=Depends(get_db),
    ):
        sql = PROFILE_SQL + " WHERE u.active=1 AND u.kind='human' AND u.id<>?"
        args = [identity[0]]
        if department_id is not None:
            sql += ' AND u.department_id=?'
            args.append(department_id)
        if role_id is not None:
            sql += ' AND u.job_role_id=?'
            args.append(role_id)
        return [
            _format_profile_row(r)
            for r in db.execute(sql + ' ORDER BY u.name,u.id LIMIT ? OFFSET ?', (*args, limit, offset))
        ]

    # ------------------------------------------------------------------
    # E2EE Tasks (AES-256-GCM ciphertext + per-user ML-KEM KEK envelope)
    # ------------------------------------------------------------------
    @app.post('/tasks', status_code=201)
    def create_e2ee_task(body: TaskCreate, identity=Depends(current), db=Depends(get_db)):
        uid = identity[0]

        try:
            ciphertext = decode_b64_strict(
                body.payload_ciphertext_b64,
                min_len=AES_GCM_MIN_CIPHERTEXT_LEN,
                max_len=MAX_PAYLOAD_CIPHERTEXT_LEN,
            )
            nonce = decode_b64_strict(body.nonce_b64, min_len=AES_GCM_NONCE_LEN, max_len=AES_GCM_NONCE_LEN)
        except ValueError as exc:
            raise HTTPException(422, str(exc))

        creator_row = db.execute('SELECT public_key_der FROM users WHERE id=? AND active=1', (uid,)).fetchone()
        if not creator_row or creator_row['public_key_der'] is None:
            raise HTTPException(400, 'Inregistreaza mai intai cheia publica ML-KEM (PUT /profile/public-key)')
        try:
            creator_envelope = validate_mlkem_envelope_b64(
                body.creator_wrapped_dek_b64, creator_row['public_key_der']
            )
        except ValueError as exc:
            raise HTTPException(422, str(exc))

        if body.department_id is not None and not db.execute(
            'SELECT 1 FROM departments WHERE id=?', (body.department_id,)
        ).fetchone():
            raise HTTPException(422, 'Departament inexistent')
        if body.role_id is not None and not db.execute(
            'SELECT 1 FROM job_roles WHERE id=?', (body.role_id,)
        ).fetchone():
            raise HTTPException(422, 'Functie inexistenta')

        seen_assignees = set()
        initial_delegates = []
        for item in body.initial_assignees:
            if item.user_id == uid or item.user_id in seen_assignees:
                raise HTTPException(422, 'Destinatar duplicat sau identic cu creatorul')
            seen_assignees.add(item.user_id)
            rec_row = db.execute(
                'SELECT public_key_der FROM users WHERE id=? AND active=1', (item.user_id,)
            ).fetchone()
            if not rec_row or rec_row['public_key_der'] is None:
                raise HTTPException(400, f'Destinatarul {item.user_id} nu este activ sau nu are cheie publica ML-KEM')
            try:
                rec_envelope = validate_mlkem_envelope_b64(item.wrapped_dek_b64, rec_row['public_key_der'])
            except ValueError as exc:
                raise HTTPException(422, str(exc))
            initial_delegates.append((item.user_id, rec_envelope, item.group_id))

        try:
            task_id = create_task(
                db,
                uid,
                ciphertext,
                nonce,
                body.deadline,
                task_id=body.id,
                key_version=body.key_version,
                department_id=body.department_id,
                role_id=body.role_id,
                wrapped_dek=creator_envelope,
                initial_delegates=initial_delegates,
            )
        except sqlite3.IntegrityError:
            raise HTTPException(409, 'Task-ul exista deja sau constrangerile de asignare au fost incalcate')

        row, participants = get_task_for_user(db, task_id, uid)
        return _serialize_task(row, participants)

    @app.get('/tasks')
    def list_my_tasks(
        status: str | None = Query(None, pattern='^(in_progress|completed)$'),
        limit: int = Query(50, ge=1, le=200),
        offset: int = Query(0, ge=0),
        identity=Depends(current),
        db=Depends(get_db),
    ):
        uid = identity[0]
        rows = list_tasks_for_user(db, uid, status=status, limit=limit, offset=offset)
        return [_serialize_task(r) for r in rows]

    @app.get('/tasks/{task_id}')
    def get_my_task(task_id: str, identity=Depends(current), db=Depends(get_db)):
        uid = identity[0]
        found = get_task_for_user(db, task_id, uid)
        if found is None:
            with transaction(db):
                audit(db, uid, 'TASK_ACCESS_DENIED', task_id)
            raise HTTPException(404, 'Task inexistent sau acces neautorizat')
        row, participants = found
        with transaction(db):
            audit(db, uid, 'TASK_READ', task_id, row['my_assignment_id'])
        return _serialize_task(row, participants)

    @app.post('/tasks/{task_id}/delegate', status_code=201)
    def delegate_task(task_id: str, body: TaskDelegate, identity=Depends(current), db=Depends(get_db)):
        uid = identity[0]
        rec_row = db.execute(
            'SELECT public_key_der FROM users WHERE id=? AND active=1', (body.recipient_id,)
        ).fetchone()
        if not rec_row or rec_row['public_key_der'] is None:
            raise HTTPException(400, 'Destinatar inexistent, inactiv sau fara cheie publica ML-KEM')
        try:
            envelope = validate_mlkem_envelope_b64(body.wrapped_dek_b64, rec_row['public_key_der'])
        except ValueError as exc:
            raise HTTPException(422, str(exc))

        try:
            assignment_id = delegate(db, task_id, uid, body.recipient_id, wrapped_dek=envelope, group_id=body.group_id)
        except PermissionError:
            with transaction(db):
                audit(db, uid, 'TASK_ACCESS_DENIED', task_id)
            raise HTTPException(403, 'Nu ai o asignare activa pe acest task')
        except sqlite3.IntegrityError as exc:
            raise HTTPException(409, f'Delegare respinsa: {exc}')

        return {'task_id': task_id, 'assignment_id': assignment_id, 'recipient_id': body.recipient_id}

    @app.post('/tasks/{task_id}/complete')
    def complete_task(task_id: str, identity=Depends(current), db=Depends(get_db)):
        uid = identity[0]
        try:
            changed = complete(db, task_id, uid)
        except PermissionError:
            with transaction(db):
                audit(db, uid, 'TASK_ACCESS_DENIED', task_id)
            raise HTTPException(404, 'Task inexistent sau acces neautorizat')
        status_row = db.execute('SELECT status FROM task_status WHERE task_id=?', (task_id,)).fetchone()
        return {
            'task_id': task_id,
            'completed_user_ids': changed,
            'task_status': status_row['status'] if status_row else 'completed',
        }

    @app.put('/tasks/{task_id}')
    def edit_task(task_id: str, body: TaskEdit, identity=Depends(current), db=Depends(get_db)):
        uid = identity[0]
        try:
            ciphertext = decode_b64_strict(body.payload_ciphertext_b64, min_len=16, max_len=MAX_PAYLOAD_CIPHERTEXT_LEN)
            nonce = decode_b64_strict(body.nonce_b64, min_len=12, max_len=12)
        except ValueError as exc:
            raise HTTPException(422, str(exc))
        with transaction(db):
            row = db.execute('SELECT t.*,s.status FROM tasks t JOIN task_status s ON s.task_id=t.id WHERE t.id=? AND t.creator_id=?', (task_id,uid)).fetchone()
            if not row:
                raise HTTPException(404, 'Task inexistent sau acces neautorizat')
            if row['revision'] != body.revision or row['status'] != 'in_progress':
                raise HTTPException(409, 'Task modificat sau finalizat. Reincarca lista.')
            if row['nonce'] == nonce:
                raise HTTPException(422, 'Nonce nou obligatoriu')
            db.execute('UPDATE tasks SET payload_ciphertext=?,nonce=?,deadline=?,revision=revision+1,updated_at=? WHERE id=?',(ciphertext,nonce,body.deadline,now(),task_id))
            audit(db,uid,'TASK_UPDATED',task_id)
        return {'ok': True}

    @app.delete('/tasks/{task_id}')
    def delete_task(task_id: str, identity=Depends(current), db=Depends(get_db)):
        uid=identity[0]
        with transaction(db):
            if not db.execute('SELECT 1 FROM tasks WHERE id=? AND creator_id=?',(task_id,uid)).fetchone():
                raise HTTPException(404,'Task inexistent sau acces neautorizat')
            audit(db,uid,'TASK_DELETED',task_id)
            db.execute('DELETE FROM tasks WHERE id=?',(task_id,))
        return {'ok':True}

    @app.get('/groups')
    def groups(identity=Depends(current), db=Depends(get_db)):
        return [dict(r) for r in db.execute("""SELECT g.id,g.name,m.user_id AS leader_id,u.name AS leader_name, CASE WHEN u.public_key_der IS NOT NULL THEN 1 ELSE 0 END AS has_public_key,
          EXISTS(SELECT 1 FROM group_members x WHERE x.group_id=g.id AND x.user_id=?) AS is_member
          FROM groups g JOIN group_members m ON m.group_id=g.id AND m.membership_role='leader'
          JOIN users u ON u.id=m.user_id WHERE u.active=1 AND g.archived_at IS NULL ORDER BY g.name""",(identity[0],))]

    @app.post('/groups', status_code=201)
    def create_group(body: GroupCreate, identity=Depends(current), db=Depends(get_db)):
        uid=identity[0]; gid=str(uuid.uuid4()); name=body.name.strip()
        if not name: raise HTTPException(422,'Nume obligatoriu')
        with transaction(db):
            db.execute('INSERT INTO groups(id,name,creator_id) VALUES(?,?,?)',(gid,name,uid))
            db.execute("INSERT INTO group_members(group_id,user_id,membership_role) VALUES(?,?,'leader')",(gid,uid))
            audit(db,uid,'GROUP_CREATED',None,detail=name)
        return {'id':gid,'name':name}

    @app.get('/groups/{gid}/members')
    def members(gid: str, identity=Depends(current), db=Depends(get_db)):
        if not db.execute('SELECT 1 FROM group_members m JOIN groups g ON g.id=m.group_id WHERE m.group_id=? AND m.user_id=? AND g.archived_at IS NULL',(gid,identity[0])).fetchone():
            raise HTTPException(403,'Nu esti membru')
        return [dict(r) for r in db.execute('SELECT u.id,u.name,m.membership_role FROM group_members m JOIN users u ON u.id=m.user_id WHERE m.group_id=?',(gid,))]

    @app.post('/groups/{gid}/members')
    def add_member(gid: str, body: GroupMember, identity=Depends(current), db=Depends(get_db)):
        uid=identity[0]
        with transaction(db):
            if not db.execute("SELECT 1 FROM group_members m JOIN groups g ON g.id=m.group_id WHERE m.group_id=? AND m.user_id=? AND m.membership_role='leader' AND g.archived_at IS NULL",(gid,uid)).fetchone():
                raise HTTPException(403,'Doar liderul poate adauga membri')
            if not db.execute("SELECT 1 FROM users WHERE id=? AND active=1 AND kind='human'",(body.user_id,)).fetchone():
                raise HTTPException(404,'Utilizator inexistent')
            cur=db.execute("INSERT OR IGNORE INTO group_members(group_id,user_id,membership_role) VALUES(?,?,'member')",(gid,body.user_id))
            if cur.rowcount:
                group=db.execute('SELECT name FROM groups WHERE id=?',(gid,)).fetchone()[0]
                target=db.execute('SELECT name FROM users WHERE id=?',(body.user_id,)).fetchone()[0]
                audit(db,uid,'GROUP_MEMBER_ADDED',None,detail=group+' · '+target)
        return {'ok':True}

    def require_group_leader(db,gid,uid):
        g=db.execute("SELECT g.name FROM groups g JOIN group_members m ON m.group_id=g.id WHERE g.id=? AND g.archived_at IS NULL AND m.user_id=? AND m.membership_role='leader'",(gid,uid)).fetchone()
        if not g: raise HTTPException(403,'Doar liderul poate gestiona grupul')
        return g['name']

    @app.delete('/groups/{gid}/members/{member_id}')
    def remove_member(gid: str, member_id: int, identity=Depends(current), db=Depends(get_db)):
        uid=identity[0]
        with transaction(db):
            group=require_group_leader(db,gid,uid)
            if member_id==uid: raise HTTPException(409,'Liderul nu poate fi eliminat')
            target=db.execute('SELECT u.name FROM group_members m JOIN users u ON u.id=m.user_id WHERE m.group_id=? AND m.user_id=?',(gid,member_id)).fetchone()
            if not target: raise HTTPException(404,'Membru inexistent')
            db.execute('DELETE FROM group_members WHERE group_id=? AND user_id=?',(gid,member_id))
            audit(db,uid,'GROUP_MEMBER_REMOVED',None,detail=group+' · '+target['name'])
        return {'ok':True}

    @app.delete('/groups/{gid}')
    def delete_group(gid: str, identity=Depends(current), db=Depends(get_db)):
        uid=identity[0]
        with transaction(db):
            group=require_group_leader(db,gid,uid)
            # Keep historical foreign keys in assignments; hide from active directory.
            db.execute('UPDATE groups SET archived_at=? WHERE id=?',(now(),gid))
            audit(db,uid,'GROUP_DELETED',None,detail=group)
        return {'ok':True}

    @app.get('/sync')
    def sync(identity=Depends(current), db=Depends(get_db)):
        uid=identity[0]
        # Read a consistent snapshot; no pagination omissions for the demo dataset.
        db.execute('BEGIN')
        try:
            ids=[r[0] for r in db.execute('SELECT task_id FROM assignments WHERE user_id=? ORDER BY task_id',(uid,))]
            tasks=[]
            for tid in ids:
                row, participants=get_task_for_user(db,tid,uid)
                tasks.append(_serialize_task(row,participants))
            notifications=[dict(r) for r in db.execute('SELECT n.id,n.task_id,n.event_type,n.actor_id,COALESCE(n.actor_name,u.name) AS actor_name,n.created_at,n.read_at FROM notifications n LEFT JOIN users u ON u.id=n.actor_id WHERE n.user_id=? ORDER BY n.id DESC',(uid,))]
            result={'tasks':tasks,'notifications':notifications,'profile':profile(db,uid),'synced_at':now()}
            db.commit()
            return result
        except BaseException:
            db.rollback()
            raise

    @app.get('/logs')
    def my_logs(identity=Depends(current), db=Depends(get_db)):
        uid=identity[0]
        # Shared workplace activity; private task actions only for participants.
        return [dict(r) for r in db.execute("""SELECT l.id,l.actor_id,COALESCE(l.actor_name,u.name,'Sistem') AS actor_name,l.action,l.task_id,l.assignment_id,l.detail,l.created_at
            FROM audit_logs l LEFT JOIN users u ON u.id=l.actor_id
            WHERE (l.actor_id=? OR l.action IN ('REGISTER','LOGIN','LOGOUT','GROUP_CREATED','GROUP_MEMBER_ADDED','GROUP_MEMBER_REMOVED','GROUP_DELETED')
                   OR EXISTS(SELECT 1 FROM assignments a WHERE a.task_id=l.task_id AND a.user_id=?))
              AND l.action NOT IN ('TASK_READ','PUBLIC_KEY_UPDATED')
            ORDER BY l.id DESC LIMIT 200""",(uid,uid))]

    # ------------------------------------------------------------------
    # Audit Trail & Notifications
    # ------------------------------------------------------------------
    @app.get('/tasks/{task_id}/audit')
    def get_task_audit(task_id: str, identity=Depends(current), db=Depends(get_db)):
        uid = identity[0]
        member = db.execute(
            'SELECT 1 FROM assignments WHERE task_id=? AND user_id=?', (task_id, uid)
        ).fetchone()
        if not member:
            with transaction(db):
                audit(db, uid, 'TASK_ACCESS_DENIED', task_id)
            raise HTTPException(404, 'Task inexistent sau acces neautorizat')
        rows = db.execute(
            """SELECT l.id, l.actor_id, COALESCE(l.actor_name,u.name,'Sistem') AS actor_name, l.action, l.task_id, l.assignment_id, l.detail, l.created_at
               FROM audit_logs l
               LEFT JOIN users u ON u.id = l.actor_id
               WHERE l.task_id = ?
               ORDER BY l.id DESC""",
            (task_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    @app.get('/notifications')
    def list_notifications(
        unread_only: bool = Query(False),
        limit: int = Query(50, ge=1, le=200),
        identity=Depends(current),
        db=Depends(get_db),
    ):
        uid = identity[0]
        sql = 'SELECT n.id,n.task_id,n.event_type,n.actor_id,COALESCE(n.actor_name,u.name) AS actor_name,n.created_at,n.read_at FROM notifications n LEFT JOIN users u ON u.id=n.actor_id WHERE n.user_id=?'
        if unread_only:
            sql += ' AND read_at IS NULL'
        sql += ' ORDER BY n.id DESC LIMIT ?'
        return [dict(r) for r in db.execute(sql, (uid, limit)).fetchall()]

    @app.post('/notifications/{notification_id}/read')
    def mark_notification_read(notification_id: int, identity=Depends(current), db=Depends(get_db)):
        uid = identity[0]
        with transaction(db):
            cur = db.execute(
                'UPDATE notifications SET read_at=? WHERE id=? AND user_id=? AND read_at IS NULL',
                (now(), notification_id, uid),
            )
        if cur.rowcount == 0:
            exists = db.execute(
                'SELECT 1 FROM notifications WHERE id=? AND user_id=?', (notification_id, uid)
            ).fetchone()
            if not exists:
                raise HTTPException(404, 'Notificare inexistenta')
        return {'ok': True}

    return app


app = make_app()
