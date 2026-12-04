"""Server-only credentials and session helpers."""
import hashlib
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError
from argon2.low_level import Type

ISSUER = 'codequest-server'
AUDIENCE = 'codequest-android'
ACCESS_MINUTES = 15
REFRESH_DAYS = 7
PASSWORDS = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, type=Type.ID)
DUMMY_HASH = PASSWORDS.hash(secrets.token_urlsafe(32))


def utcnow():
    return datetime.now(timezone.utc)


def secret_for(path: Path):
    env = os.getenv('CODEQUEST_JWT_SECRET')
    if env:
        if len(env.encode()) < 32:
            raise RuntimeError('CODEQUEST_JWT_SECRET needs at least 32 bytes')
        return env
    # Persist across server restarts, never commit this file.
    try:
        with path.open('x', encoding='utf-8') as f:
            f.write(secrets.token_urlsafe(48))
        if os.name != 'nt':
            path.chmod(0o600)
    except FileExistsError:
        pass
    secret = path.read_text(encoding='utf-8').strip()
    if len(secret.encode()) < 32:
        raise RuntimeError('Invalid JWT key file')
    return secret


def verify_password(password, encoded):
    try:
        return PASSWORDS.verify(encoded or DUMMY_HASH, password) and encoded is not None
    except (VerificationError, InvalidHashError):
        return False


def refresh_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def access_token(secret, user_id, session_id):
    now = utcnow()
    return jwt.encode({'sub': str(user_id), 'sid': session_id, 'iss': ISSUER,
                       'aud': AUDIENCE, 'iat': now, 'exp': now + timedelta(minutes=ACCESS_MINUTES),
                       'jti': str(uuid.uuid4()), 'type': 'access'}, secret, algorithm='HS256')


def decode_access(secret, token):
    data = jwt.decode(token, secret, algorithms=['HS256'], issuer=ISSUER, audience=AUDIENCE,
                      options={'require': ['sub', 'sid', 'iat', 'exp', 'jti', 'type']})
    if data['type'] != 'access' or not isinstance(data['sid'], str):
        raise jwt.InvalidTokenError('Invalid token type')
    return int(data['sub']), data['sid']
