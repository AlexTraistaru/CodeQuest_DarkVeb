"""Server-only credentials, session helpers, and ML-KEM E2EE artifact validation.
The server validates ML-KEM-768 / ML-KEM-1024 X.509 SPKI DER public keys and
envelope sizes, but NEVER holds private keys or decrypts task payloads/DEKs.
"""
import base64
import binascii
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
from cryptography.hazmat.primitives import serialization

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem as _mlkem
except ImportError:
    _mlkem = None

ISSUER = 'codequest-server'
AUDIENCE = 'codequest-android'
ACCESS_MINUTES = 15
REFRESH_DAYS = 7

# Exact X.509 SubjectPublicKeyInfo (RFC 9881 / FIPS 203) 22-byte DER headers
# OID id-alg-ml-kem-768  = 2.16.840.1.101.3.4.4.2 (raw key 1184B -> total SPKI DER 1206B)
# OID id-alg-ml-kem-1024 = 2.16.840.1.101.3.4.4.3 (raw key 1568B -> total SPKI DER 1590B)
MLKEM_SPKI_SPECS = {
    'ML-KEM-768': {
        'spki_header': bytes.fromhex('308204b2300b0609608648016503040402038204a100'),
        'der_len': 1206,
        'kem_ct_len': 1088,
        'envelope_len': 1148,  # 1088 (kem_ct) + 12 (dek_nonce) + 48 (32B DEK + 16B GCM tag)
    },
    'ML-KEM-1024': {
        'spki_header': bytes.fromhex('30820632300b06096086480165030404030382062100'),
        'der_len': 1590,
        'kem_ct_len': 1568,
        'envelope_len': 1628,  # 1568 (kem_ct) + 12 (dek_nonce) + 48 (32B DEK + 16B GCM tag)
    },
}

DEK_NONCE_LEN = 12
WRAPPED_DEK_CT_LEN = 48  # 32B AES-256 DEK + 16B GCM authentication tag
VALID_ENVELOPE_SIZES = frozenset(spec['envelope_len'] for spec in MLKEM_SPKI_SPECS.values())

AES_GCM_NONCE_LEN = 12
AES_GCM_MIN_CIPHERTEXT_LEN = 16  # 128-bit authentication tag
MAX_PAYLOAD_CIPHERTEXT_LEN = 256 * 1024  # 256 KiB per task payload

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
    return jwt.encode(
        {
            'sub': str(user_id),
            'sid': session_id,
            'iss': ISSUER,
            'aud': AUDIENCE,
            'iat': now,
            'exp': now + timedelta(minutes=ACCESS_MINUTES),
            'jti': str(uuid.uuid4()),
            'type': 'access',
        },
        secret,
        algorithm='HS256',
    )


def decode_access(secret, token):
    data = jwt.decode(
        token,
        secret,
        algorithms=['HS256'],
        issuer=ISSUER,
        audience=AUDIENCE,
        options={'require': ['sub', 'sid', 'iat', 'exp', 'jti', 'type']},
    )
    if data['type'] != 'access' or not isinstance(data['sid'], str):
        raise jwt.InvalidTokenError('Invalid token type')
    return int(data['sub']), data['sid']


def decode_b64_strict(value: str, *, min_len: int = 1, max_len: int | None = None) -> bytes:
    """Decode strict standard Base64 without accepting whitespace/garbage."""
    if not isinstance(value, str) or not value:
        raise ValueError('Base64 gol sau invalid')
    try:
        raw = base64.b64decode(value.encode('ascii'), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise ValueError('Format Base64 invalid') from exc
    if len(raw) < min_len or (max_len is not None and len(raw) > max_len):
        raise ValueError('Lungime binara invalida')
    return raw


def encode_b64(raw: bytes | None) -> str | None:
    if raw is None:
        return None
    return base64.b64encode(raw).decode('ascii')


def public_key_fingerprint(der_bytes: bytes) -> str:
    return hashlib.sha256(der_bytes).hexdigest()


def mlkem_algorithm_from_der(der_bytes: bytes) -> str:
    """Identify ML-KEM-768 or ML-KEM-1024 from exact X.509 SPKI DER header + length."""
    for alg, spec in MLKEM_SPKI_SPECS.items():
        if len(der_bytes) == spec['der_len'] and der_bytes.startswith(spec['spki_header']):
            return alg
    raise ValueError('Cheie publica ML-KEM-768 / ML-KEM-1024 (X.509 DER) invalida')


def validate_mlkem_public_key_b64(public_key_b64: str) -> tuple[bytes, str, str]:
    """Validate an X.509 SubjectPublicKeyInfo DER ML-KEM-768 or ML-KEM-1024 public key.
    Returns (canonical_der_bytes, sha256_hex_fingerprint, algorithm_name).
    """
    der = decode_b64_strict(public_key_b64, min_len=1206, max_len=1590)
    alg = mlkem_algorithm_from_der(der)

    # When cryptography>=48 is installed, also run full FIPS 203 public key validation
    if _mlkem is not None:
        try:
            pub = serialization.load_der_public_key(der)
        except ValueError as exc:
            raise ValueError('Cheie publica ML-KEM corupta sau invalida') from exc
        expected_cls = (
            _mlkem.MLKEM768PublicKey if alg == 'ML-KEM-768' else _mlkem.MLKEM1024PublicKey
        )
        if not isinstance(pub, expected_cls):
            raise ValueError('Tip de cheie publica ML-KEM neasteptat')
        der = pub.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    return der, public_key_fingerprint(der), alg


def validate_mlkem_envelope_b64(envelope_b64: str, expected_pub_der: bytes | None = None) -> bytes:
    """Validate an ML-KEM wrapped DEK envelope: kem_ct || dek_nonce(12B) || aes256gcm_dek(48B)."""
    raw = decode_b64_strict(envelope_b64, min_len=1148, max_len=1628)
    if len(raw) not in VALID_ENVELOPE_SIZES:
        raise ValueError('Dimensiune invalida pentru plicul ML-KEM (asteptat 1148B sau 1628B)')
    if expected_pub_der is not None:
        alg = mlkem_algorithm_from_der(expected_pub_der)
        expected_len = MLKEM_SPKI_SPECS[alg]['envelope_len']
        if len(raw) != expected_len:
            raise ValueError(f'Plicul wrapped_dek nu corespunde cheii {alg} a destinatarului')
    return raw
