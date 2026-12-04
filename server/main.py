"""Stage 2: authentication and profiles on the existing SQLite schema."""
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
from database import connect, initialize, transaction, audit, now
from security import (PASSWORDS, verify_password, secret_for, utcnow, refresh_hash,
                      access_token, decode_access, ACCESS_MINUTES, REFRESH_DAYS)

HERE = Path(__file__).resolve().parent
bearer = HTTPBearer(auto_error=False)
EMAIL = re.compile(r'^[^\s@]+@[^\s@]+\.[^\s@]+$')
PROFILE_SQL = '''SELECT u.id,u.name,u.email,u.department_id,u.job_role_id,
 d.name AS department,r.name AS job_role FROM users u
 LEFT JOIN departments d ON d.id=u.department_id LEFT JOIN job_roles r ON r.id=u.job_role_id'''

class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')

class Login(StrictModel):
    email: str = Field(max_length=254)
    password: str = Field(min_length=1,max_length=256)
    @field_validator('email')
    @classmethod
    def email_valid(cls, v):
        v=v.strip().lower()
        if not EMAIL.fullmatch(v): raise ValueError('Email invalid')
        return v

class Register(Login):
    name: str = Field(min_length=1,max_length=100)
    password: str = Field(min_length=8,max_length=256)
    @field_validator('name')
    @classmethod
    def name_valid(cls,v):
        if not v.strip(): raise ValueError('Nume obligatoriu')
        return v.strip()

class ProfileUpdate(StrictModel):
    name: str | None = Field(default=None,min_length=1,max_length=100)
    department_id: int | None = Field(default=None,ge=1)
    job_role_id: int | None = Field(default=None,ge=1)
    @field_validator('name')
    @classmethod
    def name_valid(cls,v):
        if v is None or not v.strip(): raise ValueError('Nume obligatoriu')
        return v.strip()

class Refresh(StrictModel):
    refresh_token: str = Field(min_length=32,max_length=512)


def make_app(db_path=None, jwt_secret=None):
    db_path = Path(db_path or os.getenv('CODEQUEST_DB', str(HERE/'server.db')))
    @asynccontextmanager
    async def lifespan(app):
        db = connect(db_path)
        try: initialize(db)
        finally: db.close()
        app.state.jwt_secret = jwt_secret or secret_for(HERE/'jwt.key')
        yield
    app = FastAPI(title='CodeQuest DarkVeb API', version='0.2.0', lifespan=lifespan)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, exc):
        # Never echo passwords, tokens or other raw input in validation responses.
        return JSONResponse(status_code=422, content={'detail': 'Verifica datele introduse'})

    def get_db():
        # FastAPI may execute dependencies and handlers on different worker threads.
        db = sqlite3.connect(db_path, isolation_level=None,timeout=10,check_same_thread=False)
        db.row_factory=sqlite3.Row
        db.execute('PRAGMA foreign_keys=ON')
        try: yield db
        finally: db.close()

    def unauthorized():
        return HTTPException(401,'Sesiune invalida sau expirata',headers={'WWW-Authenticate':'Bearer'})

    def current(request: Request, credentials: HTTPAuthorizationCredentials | None=Depends(bearer), db=Depends(get_db)):
        if not credentials: raise unauthorized()
        try: uid,sid=decode_access(request.app.state.jwt_secret, credentials.credentials)
        except (jwt.PyJWTError, ValueError, TypeError, OverflowError): raise unauthorized()
        if uid<=0: raise unauthorized()
        row=db.execute('''SELECT s.id FROM sessions s JOIN users u ON u.id=s.user_id
                WHERE s.id=? AND s.user_id=? AND s.revoked_at IS NULL AND s.expires_at>? AND u.active=1 AND u.kind='human' ''',
                (sid,uid,utcnow().isoformat())).fetchone()
        if not row: raise unauthorized()
        return uid,sid

    def profile(db,uid):
        r=db.execute(PROFILE_SQL+' WHERE u.id=?',(uid,)).fetchone()
        if not r: raise HTTPException(404,'Profil inexistent')
        return dict(r)

    def issue(db, request, uid, sid=None):
        sid=sid or str(uuid.uuid4()); refresh=secrets.token_urlsafe(48)
        exp=(utcnow()+timedelta(days=REFRESH_DAYS)).isoformat()
        db.execute('INSERT INTO sessions(id,user_id,refresh_token_hash,expires_at) VALUES(?,?,?,?)',
                   (sid,uid,refresh_hash(refresh),exp))
        return {'access_token':access_token(request.app.state.jwt_secret,uid,sid), 'refresh_token':refresh,
                'token_type':'bearer','expires_in':ACCESS_MINUTES*60,'user':profile(db,uid)}

    @app.get('/health')
    def health(): return {'status':'ok','version':'0.2.0'}

    @app.post('/auth/register',status_code=201)
    def register(body: Register,request: Request,db=Depends(get_db)):
        encoded=PASSWORDS.hash(body.password)
        try:
            with transaction(db):
                uid=db.execute('INSERT INTO users(name,email,password_hash) VALUES(?,?,?)', (body.name,body.email,encoded)).lastrowid
                audit(db,uid,'REGISTER',None)
                result=issue(db,request,uid)
        except sqlite3.IntegrityError:
            raise HTTPException(409,'Email deja folosit')
        return result

    @app.post('/auth/login')
    def login(body: Login,request: Request,db=Depends(get_db)):
        row=db.execute("SELECT id,password_hash FROM users WHERE email=? AND active=1 AND kind='human'", (body.email,)).fetchone()
        if not verify_password(body.password,row['password_hash'] if row else None) or row is None:
            raise HTTPException(401,'Email sau parola incorecta')
        with transaction(db):
            if PASSWORDS.check_needs_rehash(row['password_hash']):
                db.execute('UPDATE users SET password_hash=? WHERE id=? AND password_hash=?',
                           (PASSWORDS.hash(body.password),row['id'],row['password_hash']))
            audit(db,row['id'],'LOGIN',None)
            result=issue(db,request,row['id'])
        return result

    @app.post('/auth/refresh')
    def refresh(body: Refresh,request: Request,db=Depends(get_db)):
        with transaction(db):
            row=db.execute('''SELECT s.id,s.user_id FROM sessions s JOIN users u ON u.id=s.user_id
             WHERE s.refresh_token_hash=? AND s.revoked_at IS NULL AND s.expires_at>? AND u.active=1 AND u.kind='human' ''',
             (refresh_hash(body.refresh_token),utcnow().isoformat())).fetchone()
            if not row: raise unauthorized()
            db.execute('UPDATE sessions SET revoked_at=? WHERE id=?',(now(),row['id']))
            result=issue(db,request,row['user_id'])
        return result

    @app.post('/auth/logout')
    def logout(identity=Depends(current),db=Depends(get_db)):
        uid,sid=identity
        with transaction(db):
            db.execute('UPDATE sessions SET revoked_at=? WHERE id=? AND revoked_at IS NULL',(now(),sid))
            audit(db,uid,'LOGOUT',None)
        return {'ok':True}

    @app.get('/profile')
    def get_profile(identity=Depends(current),db=Depends(get_db)):
        return profile(db,identity[0])

    @app.put('/profile', include_in_schema=False)  # Android HttpURLConnection compatibility
    @app.patch('/profile')
    def update_profile(body: ProfileUpdate,identity=Depends(current),db=Depends(get_db)):
        fields=body.model_dump(exclude_unset=True); uid=identity[0]
        if not fields: return profile(db,uid)
        with transaction(db):
            for field,table in [('department_id','departments'),('job_role_id','job_roles')]:
                if field in fields and fields[field] is not None and not db.execute(f'SELECT 1 FROM {table} WHERE id=?',(fields[field],)).fetchone():
                    raise HTTPException(422,'Departament sau functie inexistenta')
            # Names come exclusively from the validated model, never raw request keys.
            db.execute('UPDATE users SET '+','.join(f'{key}=?' for key in fields)+',updated_at=? WHERE id=?',(*fields.values(),now(),uid))
            audit(db,uid,'PROFILE_UPDATED',None)
        return profile(db,uid)

    @app.get('/departments')
    def departments(identity=Depends(current),db=Depends(get_db)):
        return [dict(r) for r in db.execute('SELECT id,name FROM departments ORDER BY name')]

    @app.get('/roles')
    def roles(identity=Depends(current),db=Depends(get_db)):
        return [dict(r) for r in db.execute('SELECT id,name FROM job_roles ORDER BY name')]

    @app.get('/users')
    def users(department_id: int | None=Query(None,ge=1), role_id: int | None=Query(None,ge=1),
              limit: int=Query(100,ge=1,le=200), offset: int=Query(0,ge=0),
              identity=Depends(current),db=Depends(get_db)):
        sql=PROFILE_SQL+" WHERE u.active=1 AND u.kind='human' AND u.id<>?"
        args=[identity[0]]
        if department_id is not None: sql+=' AND u.department_id=?'; args.append(department_id)
        if role_id is not None: sql+=' AND u.job_role_id=?'; args.append(role_id)
        return [dict(r) for r in db.execute(sql+' ORDER BY u.name,u.id LIMIT ? OFFSET ?',(*args,limit,offset))]

    return app

app=make_app()
