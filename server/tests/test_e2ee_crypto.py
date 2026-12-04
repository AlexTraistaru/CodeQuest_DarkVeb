import base64
import os
import unittest
from cryptography.exceptions import InvalidTag
from database import connect, initialize, create_task, delegate, set_public_key, get_task_for_user
from e2ee_client import (
    mlkem,
    generate_mlkem_keypair,
    encrypt_task_for_upload,
    rewrap_dek_for_delegate,
    decrypt_task_from_server,
    pack_mlkem_envelope_from_secret,
    unpack_mlkem_envelope_with_secret,
)


class MlKemEnvelopeUnitTests(unittest.TestCase):
    """Tests HKDF-SHA256 KEK derivation + AES-256-GCM DEK envelope packing & AAD tamper resistance."""

    def test_envelope_pack_unpack_and_aad_binding(self):
        dek = os.urandom(32)
        shared_secret = os.urandom(32)
        kem_ct = os.urandom(1088)
        task_id = '11111111-2222-4333-8444-555555555555'

        env_b64 = pack_mlkem_envelope_from_secret(
            dek, shared_secret, kem_ct, task_id=task_id, recipient_id=2, key_version=1
        )
        self.assertEqual(len(base64.b64decode(env_b64)), 1148)

        # Correct parameters recover exact DEK
        recovered = unpack_mlkem_envelope_with_secret(
            env_b64, shared_secret, task_id=task_id, my_user_id=2, key_version=1
        )
        self.assertEqual(recovered, dek)

        # Wrong user_id fails KEK/AAD verification (prevents envelope replay to another user)
        with self.assertRaises(InvalidTag):
            unpack_mlkem_envelope_with_secret(
                env_b64, shared_secret, task_id=task_id, my_user_id=3, key_version=1
            )

        # Wrong task_id fails KEK/AAD verification (prevents moving envelope across tasks)
        with self.assertRaises(InvalidTag):
            unpack_mlkem_envelope_with_secret(
                env_b64, shared_secret, task_id='99999999-2222-4333-8444-555555555555', my_user_id=2, key_version=1
            )

        # Flipping 1 bit in kem_ciphertext inside the envelope fails AAD check
        raw = bytearray(base64.b64decode(env_b64))
        raw[0] ^= 0x01
        with self.assertRaises(InvalidTag):
            unpack_mlkem_envelope_with_secret(
                base64.b64encode(bytes(raw)).decode('ascii'),
                shared_secret,
                task_id=task_id,
                my_user_id=2,
                key_version=1,
            )


@unittest.skipIf(mlkem is None, 'Necesita cryptography>=48.0.0 pentru suport ML-KEM nativ')
class E2eeMlKemFlowTests(unittest.TestCase):
    def setUp(self):
        self.db = connect(':memory:')
        initialize(self.db)
        self.db.executemany(
            'INSERT INTO users(id,name,email,password_hash) VALUES(?,?,?,?)',
            [
                (1, 'Ion (Device 1)', 'ion@example.com', 'TEST'),
                (2, 'Ana (Device 2)', 'ana@example.com', 'TEST'),
                (3, 'Mihai (Device 3)', 'mihai@example.com', 'TEST'),
            ],
        )
        self.priv1, self.pub1, self.fp1 = generate_mlkem_keypair('ML-KEM-768')
        self.priv2, self.pub2, self.fp2 = generate_mlkem_keypair('ML-KEM-768')
        self.priv3, self.pub3, self.fp3 = generate_mlkem_keypair('ML-KEM-1024')

        set_public_key(self.db, 1, base64.b64decode(self.pub1), self.fp1)
        set_public_key(self.db, 2, base64.b64decode(self.pub2), self.fp2)
        set_public_key(self.db, 3, base64.b64decode(self.pub3), self.fp3)

    def tearDown(self):
        self.db.close()

    def test_device1_encrypts_and_device2_decrypts_locally_with_mlkem(self):
        secret_title = 'Reseteaza serverul de facturare'
        secret_desc = 'Cod mentenanta intern #8841 - confidential'

        req = encrypt_task_for_upload(
            title=secret_title,
            description=secret_desc,
            creator_id=1,
            creator_public_key_b64=self.pub1,
            deadline='2026-12-31',
            recipients={2: self.pub2},
        )
        task_id = create_task(
            self.db,
            1,
            base64.b64decode(req['payload_ciphertext_b64']),
            base64.b64decode(req['nonce_b64']),
            req['deadline'],
            task_id=req['id'],
            key_version=req['key_version'],
            wrapped_dek=base64.b64decode(req['creator_wrapped_dek_b64']),
            initial_delegates=[
                (a['user_id'], base64.b64decode(a['wrapped_dek_b64']))
                for a in req['initial_assignees']
            ],
        )

        # Verify SQLite stores zero plaintext
        raw_row = self.db.execute('SELECT payload_ciphertext FROM tasks WHERE id=?', (task_id,)).fetchone()
        self.assertNotIn(b'facturare', raw_row['payload_ciphertext'])
        self.assertNotIn(b'8841', raw_row['payload_ciphertext'])

        # Device 2 fetches from DB and decrypts locally using ML-KEM-768 private key
        row2, _ = get_task_for_user(self.db, task_id, 2)
        self.assertEqual(len(row2['my_wrapped_dek']), 1148)
        server_payload_for_2 = {
            'id': row2['id'],
            'my_user_id': row2['my_user_id'],
            'key_version': row2['key_version'],
            'nonce_b64': base64.b64encode(row2['nonce']).decode('ascii'),
            'payload_ciphertext_b64': base64.b64encode(row2['payload_ciphertext']).decode('ascii'),
            'wrapped_dek_b64': base64.b64encode(row2['my_wrapped_dek']).decode('ascii'),
        }
        decrypted_2 = decrypt_task_from_server(server_payload_for_2, self.priv2)
        self.assertEqual(decrypted_2['title'], secret_title)
        self.assertEqual(decrypted_2['description'], secret_desc)

        # Device 2 delegates to Device 3 (ML-KEM-1024) by re-wrapping DEK locally
        wrapped_for_3_b64 = rewrap_dek_for_delegate(
            server_payload_for_2['wrapped_dek_b64'],
            self.priv2,
            task_id=task_id,
            my_user_id=2,
            recipient_id=3,
            recipient_public_key_b64=self.pub3,
        )
        delegate(self.db, task_id, 2, 3, wrapped_dek=base64.b64decode(wrapped_for_3_b64))

        row3, _ = get_task_for_user(self.db, task_id, 3)
        self.assertEqual(len(row3['my_wrapped_dek']), 1628)  # ML-KEM-1024 envelope size
        decrypted_3 = decrypt_task_from_server(
            {
                'id': row3['id'],
                'my_user_id': row3['my_user_id'],
                'key_version': row3['key_version'],
                'nonce_b64': base64.b64encode(row3['nonce']).decode('ascii'),
                'payload_ciphertext_b64': base64.b64encode(row3['payload_ciphertext']).decode('ascii'),
                'wrapped_dek_b64': base64.b64encode(row3['my_wrapped_dek']).decode('ascii'),
            },
            self.priv3,
        )
        self.assertEqual(decrypted_3['title'], secret_title)

        # Wrong ML-KEM private key produces implicit rejection secret -> AES-GCM InvalidTag
        with self.assertRaises(InvalidTag):
            decrypt_task_from_server(server_payload_for_2, self.priv1)

        # Tampering with task_id (AAD mismatch) fails verification
        tampered = dict(server_payload_for_2, id='00000000-0000-0000-0000-000000000000')
        with self.assertRaises(InvalidTag):
            decrypt_task_from_server(tampered, self.priv2)


if __name__ == '__main__':
    unittest.main()
