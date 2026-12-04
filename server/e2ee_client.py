"""Client / Agent-side E2EE cryptography helper (AES-256-GCM + ML-KEM KEK envelope).

IMPORTANT: This module runs EXCLUSIVELY on client devices or autonomous agents,
NEVER on the FastAPI server. Requires cryptography>=48.0.0 for native ML-KEM.

Cryptographic contract (100% interoperable with Android Studio + Bouncy Castle):
  1. Task payload encryption (AES-256-GCM):
     - DEK = 32 random bytes per task
     - nonce = 12 random bytes
     - AAD_payload = f"{task_id}:v{key_version}".encode("utf-8")
     - plaintext = compact UTF-8 JSON {"title": "...", "description": "...", "metadata": {...}}

  2. Per-recipient ML-KEM KEK envelope (stored in assignments.wrapped_dek):
     - (shared_secret [32B], kem_ct [1088B or 1568B]) = ML-KEM.encapsulate(recipient_pub_der)
       (On Android Bouncy Castle: use KEMGenerateSpec.Builder(...).withNoKdf().build())
     - KEK [32B] = HKDF-SHA256(ikm=shared_secret, salt=None,
                               info=f"dek-wrap:{task_id}:{recipient_id}:v{key_version}".encode("utf-8"))
     - dek_nonce [12B] = 12 random bytes
     - AAD_dek = f"{task_id}:{recipient_id}:v{key_version}".encode("utf-8") + kem_ct
     - wrapped_dek [48B] = AES-256-GCM(KEK, dek_nonce, DEK, AAD_dek)
     - envelope = kem_ct || dek_nonce || wrapped_dek  (1148B for ML-KEM-768, 1628B for ML-KEM-1024)
"""
import base64
import hashlib
import json
import os
import uuid
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem
except ImportError:
    mlkem = None

DEK_LEN = 32
NONCE_LEN = 12
WRAPPED_DEK_LEN = 48  # 32B DEK + 16B AES-GCM tag

MLKEM_CT_BY_ENVELOPE_LEN = {
    1148: 1088,  # ML-KEM-768
    1628: 1568,  # ML-KEM-1024
}


def _require_mlkem():
    if mlkem is None:
        raise RuntimeError(
            'e2ee_client.py necesita cryptography>=48.0.0 pentru suport ML-KEM nativ. '
            'Ruleaza: pip install "cryptography>=48.0.0"'
        )


def _payload_aad(task_id: str, key_version: int) -> bytes:
    return f'{task_id}:v{key_version}'.encode('utf-8')


def _derive_kek(shared_secret: bytes, task_id: str, user_id: int, key_version: int) -> bytes:
    if len(shared_secret) != 32:
        raise ValueError('ML-KEM shared_secret trebuie sa aiba exact 32 octeti')
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=f'dek-wrap:{task_id}:{user_id}:v{key_version}'.encode('utf-8'),
    ).derive(shared_secret)


def _dek_aad(task_id: str, user_id: int, key_version: int, kem_ct: bytes) -> bytes:
    return f'{task_id}:{user_id}:v{key_version}'.encode('utf-8') + kem_ct


def _encapsulate_compat(public_key) -> tuple[bytes, bytes]:
    """Return (shared_secret [32B], kem_ct [1088B or 1568B]) regardless of tuple order."""
    first, second = public_key.encapsulate()
    if len(first) == 32 and len(second) in (1088, 1568):
        return first, second
    if len(second) == 32 and len(first) in (1088, 1568):
        return second, first
    raise ValueError('Rezultat encapsulate() ML-KEM cu dimensiuni neasteptate')


def generate_mlkem_keypair(algorithm: str = 'ML-KEM-768'):
    """Generate a client/agent ML-KEM keypair and return (private_key, public_key_b64, fingerprint)."""
    _require_mlkem()
    if algorithm == 'ML-KEM-768':
        private_key = mlkem.MLKEM768PrivateKey.generate()
    elif algorithm == 'ML-KEM-1024':
        private_key = mlkem.MLKEM1024PrivateKey.generate()
    else:
        raise ValueError(f'Algoritm ML-KEM nesuportat: {algorithm}')

    pub_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_b64 = base64.b64encode(pub_der).decode('ascii')
    fingerprint = hashlib.sha256(pub_der).hexdigest()
    return private_key, pub_b64, fingerprint


def fingerprint_from_b64(public_key_b64: str) -> str:
    return hashlib.sha256(base64.b64decode(public_key_b64)).hexdigest()


def pack_mlkem_envelope_from_secret(
    dek: bytes,
    shared_secret: bytes,
    kem_ct: bytes,
    *,
    task_id: str,
    recipient_id: int,
    key_version: int = 1,
) -> str:
    """Derive KEK via HKDF-SHA256, wrap DEK with AES-256-GCM, and return Base64 envelope."""
    if len(dek) != DEK_LEN:
        raise ValueError('AES-256 DEK trebuie sa aiba exact 32 octeti')
    if len(kem_ct) not in (1088, 1568):
        raise ValueError('kem_ct ML-KEM trebuie sa aiba 1088B (768) sau 1568B (1024)')

    kek = _derive_kek(shared_secret, task_id, recipient_id, key_version)
    dek_nonce = os.urandom(NONCE_LEN)
    aad = _dek_aad(task_id, recipient_id, key_version, kem_ct)
    wrapped_dek = AESGCM(kek).encrypt(dek_nonce, dek, aad)
    return base64.b64encode(kem_ct + dek_nonce + wrapped_dek).decode('ascii')


def split_mlkem_envelope(envelope_b64: str) -> tuple[bytes, bytes, bytes]:
    raw = base64.b64decode(envelope_b64)
    kem_ct_len = MLKEM_CT_BY_ENVELOPE_LEN.get(len(raw))
    if kem_ct_len is None:
        raise ValueError(f'Lungime invalida pentru plicul ML-KEM: {len(raw)} octeti')
    kem_ct = raw[:kem_ct_len]
    dek_nonce = raw[kem_ct_len : kem_ct_len + NONCE_LEN]
    wrapped_dek = raw[kem_ct_len + NONCE_LEN :]
    if len(wrapped_dek) != WRAPPED_DEK_LEN:
        raise ValueError('Lungime invalida pentru wrapped_dek din plicul ML-KEM')
    return kem_ct, dek_nonce, wrapped_dek


def unpack_mlkem_envelope_with_secret(
    envelope_b64: str,
    shared_secret: bytes,
    *,
    task_id: str,
    my_user_id: int,
    key_version: int = 1,
) -> bytes:
    """Derive KEK via HKDF-SHA256 and decrypt the 32-byte AES-256 DEK."""
    kem_ct, dek_nonce, wrapped_dek = split_mlkem_envelope(envelope_b64)
    kek = _derive_kek(shared_secret, task_id, my_user_id, key_version)
    aad = _dek_aad(task_id, my_user_id, key_version, kem_ct)
    dek = AESGCM(kek).decrypt(dek_nonce, wrapped_dek, aad)
    if len(dek) != DEK_LEN:
        raise ValueError('DEK decriptat nu are 32 octeti')
    return dek


def wrap_dek(
    dek: bytes,
    recipient_public_key_b64: str,
    *,
    task_id: str,
    recipient_id: int,
    key_version: int = 1,
) -> str:
    """Encapsulate a fresh KEK with recipient's ML-KEM public key and wrap DEK with AES-256-GCM."""
    _require_mlkem()
    pub = serialization.load_der_public_key(base64.b64decode(recipient_public_key_b64))
    shared_secret, kem_ct = _encapsulate_compat(pub)
    return pack_mlkem_envelope_from_secret(
        dek,
        shared_secret,
        kem_ct,
        task_id=task_id,
        recipient_id=recipient_id,
        key_version=key_version,
    )


def unwrap_dek(
    envelope_b64: str,
    private_key,
    *,
    task_id: str,
    my_user_id: int,
    key_version: int = 1,
) -> bytes:
    """Decapsulate KEK with recipient's ML-KEM private key and unwrap the AES-256 DEK."""
    kem_ct, _, _ = split_mlkem_envelope(envelope_b64)
    shared_secret = private_key.decapsulate(kem_ct)
    return unpack_mlkem_envelope_with_secret(
        envelope_b64,
        shared_secret,
        task_id=task_id,
        my_user_id=my_user_id,
        key_version=key_version,
    )


def encrypt_task_for_upload(
    title: str,
    description: str,
    creator_id: int,
    creator_public_key_b64: str,
    deadline: str,
    *,
    task_id: str | None = None,
    metadata: dict | None = None,
    recipients: dict[int, str] | None = None,
    key_version: int = 1,
    department_id: int | None = None,
    role_id: int | None = None,
) -> dict:
    """Device 1: encrypt task payload with AES-256-GCM and wrap DEK into ML-KEM envelopes
    for creator and any initial assignees ({user_id: mlkem_public_key_b64}).
    Returns a dict ready to POST to /tasks.
    """
    task_id = task_id or str(uuid.uuid4())
    dek = os.urandom(DEK_LEN)
    nonce = os.urandom(NONCE_LEN)
    payload_obj = {'title': title, 'description': description, 'metadata': metadata or {}}
    plaintext = json.dumps(payload_obj, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    ciphertext = AESGCM(dek).encrypt(nonce, plaintext, _payload_aad(task_id, key_version))

    creator_envelope = wrap_dek(
        dek,
        creator_public_key_b64,
        task_id=task_id,
        recipient_id=creator_id,
        key_version=key_version,
    )
    initial_assignees = []
    if recipients:
        for uid, pub_b64 in recipients.items():
            initial_assignees.append({
                'user_id': uid,
                'wrapped_dek_b64': wrap_dek(
                    dek,
                    pub_b64,
                    task_id=task_id,
                    recipient_id=uid,
                    key_version=key_version,
                ),
            })

    body = {
        'id': task_id,
        'payload_ciphertext_b64': base64.b64encode(ciphertext).decode('ascii'),
        'nonce_b64': base64.b64encode(nonce).decode('ascii'),
        'key_version': key_version,
        'deadline': deadline,
        'creator_wrapped_dek_b64': creator_envelope,
        'initial_assignees': initial_assignees,
    }
    if department_id is not None:
        body['department_id'] = department_id
    if role_id is not None:
        body['role_id'] = role_id
    return body


def rewrap_dek_for_delegate(
    my_envelope_b64: str,
    my_private_key,
    *,
    task_id: str,
    my_user_id: int,
    recipient_id: int,
    recipient_public_key_b64: str,
    key_version: int = 1,
) -> str:
    """Device 1/2: unwrap own ML-KEM DEK envelope locally and wrap DEK into a fresh ML-KEM envelope for recipient."""
    dek = unwrap_dek(
        my_envelope_b64,
        my_private_key,
        task_id=task_id,
        my_user_id=my_user_id,
        key_version=key_version,
    )
    return wrap_dek(
        dek,
        recipient_public_key_b64,
        task_id=task_id,
        recipient_id=recipient_id,
        key_version=key_version,
    )


def decrypt_task_from_server(
    task_response: dict,
    my_private_key,
    *,
    my_user_id: int | None = None,
) -> dict:
    """Device 2 (or Device 1): decapsulate personal ML-KEM envelope and decrypt AES-256-GCM payload."""
    task_id = task_response['id']
    key_version = task_response.get('key_version', 1)
    uid = my_user_id if my_user_id is not None else task_response['my_user_id']
    dek = unwrap_dek(
        task_response['wrapped_dek_b64'],
        my_private_key,
        task_id=task_id,
        my_user_id=uid,
        key_version=key_version,
    )
    nonce = base64.b64decode(task_response['nonce_b64'])
    ciphertext = base64.b64decode(task_response['payload_ciphertext_b64'])
    plaintext = AESGCM(dek).decrypt(nonce, ciphertext, _payload_aad(task_id, key_version))
    return json.loads(plaintext.decode('utf-8'))
