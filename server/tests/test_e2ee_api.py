import tempfile
import unittest
from pathlib import Path
from fastapi.testclient import TestClient
from main import make_app
from database import connect
from e2ee_client import (
    mlkem,
    generate_mlkem_keypair,
    encrypt_task_for_upload,
    rewrap_dek_for_delegate,
    decrypt_task_from_server,
)


@unittest.skipIf(mlkem is None, 'Necesita cryptography>=48.0.0 pentru suport ML-KEM nativ')
class E2eeMlKemApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / 'e2ee_mlkem_test.db'
        self.client = TestClient(make_app(self.path, 'test-secret-which-is-at-least-32-bytes-long'))
        self.client.__enter__()

    def tearDown(self):
        self.client.__exit__(None, None, None)
        self.temp.cleanup()

    def register_device(self, email, name, algorithm='ML-KEM-768'):
        priv, pub_b64, fp = generate_mlkem_keypair(algorithm)
        r = self.client.post(
            '/auth/register',
            json={
                'email': email,
                'name': name,
                'password': 'a-very-strong-password',
                'public_key_b64': pub_b64,
            },
        )
        self.assertEqual(r.status_code, 201, r.text)
        data = r.json()
        return {
            'id': data['user']['id'],
            'headers': {'Authorization': 'Bearer ' + data['access_token']},
            'priv': priv,
            'pub_b64': pub_b64,
            'fp': fp,
            'alg': algorithm,
        }

    def test_full_mlkem_e2ee_task_flow_between_devices(self):
        dev1 = self.register_device('ion@example.com', 'Ion', 'ML-KEM-768')
        dev2 = self.register_device('ana@example.com', 'Ana', 'ML-KEM-768')
        dev3 = self.register_device('mihai@example.com', 'Mihai', 'ML-KEM-1024')

        # Device 1 fetches Device 2 ML-KEM public key & verifies fingerprint
        pk_resp = self.client.get(f"/users/{dev2['id']}/public-key", headers=dev1['headers'])
        self.assertEqual(pk_resp.status_code, 200, pk_resp.text)
        self.assertEqual(pk_resp.json()['algorithm'], 'ML-KEM-768')
        self.assertEqual(pk_resp.json()['public_key_fingerprint'], dev2['fp'])

        # Device 1 encrypts locally with AES-256-GCM + ML-KEM-768 KEK envelopes
        payload = encrypt_task_for_upload(
            title='Audit post-cuantic',
            description='Verifica facturile din contul intern #42',
            creator_id=dev1['id'],
            creator_public_key_b64=dev1['pub_b64'],
            deadline='2026-12-20',
            recipients={dev2['id']: pk_resp.json()['public_key_b64']},
        )
        create_resp = self.client.post('/tasks', headers=dev1['headers'], json=payload)
        self.assertEqual(create_resp.status_code, 201, create_resp.text)
        task_id = create_resp.json()['id']

        # Confirm SQLite does NOT contain plaintext
        db = connect(self.path)
        try:
            raw = db.execute('SELECT payload_ciphertext FROM tasks WHERE id=?', (task_id,)).fetchone()[0]
            self.assertNotIn(b'Audit', raw)
            self.assertNotIn(b'facturile', raw)
        finally:
            db.close()

        # Device 3 (unauthorized) is blocked with 404 and logged as TASK_ACCESS_DENIED
        denied = self.client.get(f'/tasks/{task_id}', headers=dev3['headers'])
        self.assertEqual(denied.status_code, 404)

        # Device 2 lists tasks, fetches task, and decrypts locally
        listed = self.client.get('/tasks', headers=dev2['headers'])
        self.assertEqual(listed.status_code, 200)
        self.assertEqual(len(listed.json()), 1)

        fetched_2 = self.client.get(f'/tasks/{task_id}', headers=dev2['headers'])
        self.assertEqual(fetched_2.status_code, 200, fetched_2.text)
        decrypted_2 = decrypt_task_from_server(fetched_2.json(), dev2['priv'])
        self.assertEqual(decrypted_2['title'], 'Audit post-cuantic')
        self.assertEqual(decrypted_2['description'], 'Verifica facturile din contul intern #42')

        # Device 2 delegates to Device 3 (ML-KEM-1024) by re-wrapping DEK locally
        pk3_resp = self.client.get(f"/users/{dev3['id']}/public-key", headers=dev2['headers'])
        self.assertEqual(pk3_resp.json()['algorithm'], 'ML-KEM-1024')
        wrapped_for_3 = rewrap_dek_for_delegate(
            fetched_2.json()['wrapped_dek_b64'],
            dev2['priv'],
            task_id=task_id,
            my_user_id=dev2['id'],
            recipient_id=dev3['id'],
            recipient_public_key_b64=pk3_resp.json()['public_key_b64'],
        )
        del_resp = self.client.post(
            f'/tasks/{task_id}/delegate',
            headers=dev2['headers'],
            json={'recipient_id': dev3['id'], 'wrapped_dek_b64': wrapped_for_3},
        )
        self.assertEqual(del_resp.status_code, 201, del_resp.text)

        # Device 3 can now fetch and decrypt locally with ML-KEM-1024
        fetched_3 = self.client.get(f'/tasks/{task_id}', headers=dev3['headers'])
        self.assertEqual(fetched_3.status_code, 200)
        self.assertEqual(decrypt_task_from_server(fetched_3.json(), dev3['priv'])['title'], 'Audit post-cuantic')

        # Complete task from leaf -> propagates to root
        comp = self.client.post(f'/tasks/{task_id}/complete', headers=dev3['headers'])
        self.assertEqual(comp.status_code, 200)
        self.assertEqual(comp.json()['task_status'], 'completed')

        # Audit trail contains creation, denial, reads, delegation, completion
        audit_resp = self.client.get(f'/tasks/{task_id}/audit', headers=dev1['headers'])
        self.assertEqual(audit_resp.status_code, 200)
        actions = [a['action'] for a in audit_resp.json()]
        self.assertIn('TASK_CREATED', actions)
        self.assertIn('TASK_ACCESS_DENIED', actions)
        self.assertIn('TASK_READ', actions)
        self.assertIn('TASK_DELEGATED', actions)
        self.assertIn('ASSIGNMENT_COMPLETED_MANUAL', actions)

        # Notifications delivered to Device 2
        notifs_2 = self.client.get('/notifications?unread_only=true', headers=dev2['headers']).json()
        self.assertTrue(any(n['event_type'] == 'TASK_ASSIGNED' for n in notifs_2))
        self.assertTrue(any(n['event_type'] == 'TASK_COMPLETED' for n in notifs_2))


if __name__ == '__main__':
    unittest.main()
