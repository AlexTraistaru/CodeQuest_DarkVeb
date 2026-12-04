import sqlite3
import unittest
from database import connect, initialize, create_task, delegate, complete, set_public_key, get_task_for_user

MLKEM768_DER_HEADER = bytes.fromhex('308204b2300b0609608648016503040402038204a100')
FAKE_MLKEM768_DER = MLKEM768_DER_HEADER + (b'K' * 1184)
FAKE_ENV_768 = b'E' * 1148
FAKE_ENV_1024 = b'F' * 1628


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.db = connect(':memory:')
        initialize(self.db)
        self.db.executemany(
            'INSERT INTO users(id,name,email,password_hash) VALUES(?,?,?,?)',
            [(i, f'User {i}', f'u{i}@example.invalid', 'TEST ONLY') for i in range(1, 7)],
        )
        # Synthetic opaque bytes, NOT actual ciphertext: tests cover DB behavior, not crypto.
        self.task = create_task(self.db, 1, b'x' * 32, b'n' * 12, '2026-12-05', wrapped_dek=FAKE_ENV_768)

    def tearDown(self):
        self.db.close()

    def done(self):
        return {r[0] for r in self.db.execute("SELECT user_id FROM assignments WHERE status='completed'")}

    def tree(self):
        delegate(self.db, self.task, 1, 2, wrapped_dek=b'2' * 1148)
        delegate(self.db, self.task, 2, 3, wrapped_dek=b'3' * 1148)
        delegate(self.db, self.task, 2, 4, wrapped_dek=b'4' * 1628)

    def test_siblings_independent_and_propagate(self):
        self.tree()
        complete(self.db, self.task, 3)
        self.assertEqual(self.done(), {3})
        complete(self.db, self.task, 4)
        self.assertEqual(self.done(), {1, 2, 3, 4})
        self.assertEqual(complete(self.db, self.task, 4), [])
        self.assertEqual(self.db.execute('SELECT status FROM task_status').fetchone()[0], 'completed')
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM notifications WHERE event_type='TASK_COMPLETED'").fetchone()[0], 4
        )

    def test_ancestor_manual(self):
        self.tree()
        complete(self.db, self.task, 2)
        self.assertEqual(self.done(), {1, 2, 3, 4})

    def test_root_manual(self):
        self.tree()
        complete(self.db, self.task, 1)
        self.assertEqual(self.done(), {1, 2, 3, 4})

    def test_three_direct_children(self):
        for i in (2, 3, 4):
            delegate(self.db, self.task, 1, i, wrapped_dek=bytes([i]) * 1148)
        complete(self.db, self.task, 2)
        complete(self.db, self.task, 3)
        self.assertEqual(self.done(), {2, 3})
        complete(self.db, self.task, 4)
        self.assertEqual(self.done(), {1, 2, 3, 4})

    def test_other_branch_stays_open(self):
        delegate(self.db, self.task, 1, 2)
        delegate(self.db, self.task, 1, 3)
        delegate(self.db, self.task, 2, 4)
        complete(self.db, self.task, 2)
        self.assertEqual(self.done(), {2, 4})

    def test_invalid_assignments(self):
        delegate(self.db, self.task, 1, 2)
        for target in (1, 2, 0):
            with self.assertRaises(sqlite3.IntegrityError):
                delegate(self.db, self.task, 2, target)
        with self.assertRaises(PermissionError):
            delegate(self.db, self.task, 5, 6)
        with self.assertRaises(PermissionError):
            complete(self.db, self.task, 5)
        delegate(self.db, self.task, 2, 3)
        delegate(self.db, self.task, 2, 4)
        with self.assertRaises(sqlite3.IntegrityError):
            delegate(self.db, self.task, 2, 5)
        complete(self.db, self.task, 2)
        with self.assertRaises(PermissionError):
            delegate(self.db, self.task, 2, 6)

    def test_mlkem_envelope_constraints_isolation_and_audit_immutability(self):
        delegate(self.db, self.task, 1, 2, wrapped_dek=FAKE_ENV_1024)
        # User 2 gets only their own 1628-byte ML-KEM-1024 envelope
        row2, participants = get_task_for_user(self.db, self.task, 2)
        self.assertEqual(row2['my_wrapped_dek'], FAKE_ENV_1024)
        self.assertEqual(row2['my_user_id'], 2)
        for p in participants:
            self.assertNotIn('wrapped_dek', p)
        # Unauthorized user 5 gets None
        self.assertIsNone(get_task_for_user(self.db, self.task, 5))
        # Reject RSA-sized (256B) wrapped_dek under v3 ML-KEM schema
        with self.assertRaises(sqlite3.IntegrityError):
            delegate(self.db, self.task, 2, 3, wrapped_dek=b'R' * 256)
        # wrapped_dek is immutable once stored
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute('UPDATE assignments SET wrapped_dek=? WHERE user_id=2', (FAKE_ENV_768,))
        # audit_logs is append-only (UPDATE and DELETE forbidden)
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE audit_logs SET action='TAMPERED' WHERE id=1")
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute('DELETE FROM audit_logs WHERE id=1')
        # set_public_key stores ML-KEM-768 DER (1206B) and rejects invalid length
        set_public_key(self.db, 1, FAKE_MLKEM768_DER, 'a' * 64)
        u = self.db.execute('SELECT public_key_fingerprint FROM users WHERE id=1').fetchone()
        self.assertEqual(u['public_key_fingerprint'], 'a' * 64)
        with self.assertRaises(sqlite3.IntegrityError):
            set_public_key(self.db, 2, b'X' * 294, 'b' * 64)


if __name__ == '__main__':
    unittest.main()
