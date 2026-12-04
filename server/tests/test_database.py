import sqlite3
import unittest
from database import connect, initialize, create_task, delegate, complete

class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.db=connect(':memory:')
        initialize(self.db)
        self.db.executemany('INSERT INTO users(id,name,email,password_hash) VALUES(?,?,?,?)',[(i,f'User {i}',f'u{i}@example.invalid','TEST ONLY') for i in range(1,7)])
        # Synthetic opaque bytes, NOT actual ciphertext: tests cover DB behavior, not crypto.
        self.task=create_task(self.db,1,b'x'*32,b'n'*12,'2026-12-05')
    def tearDown(self): self.db.close()
    def done(self):
        return {r[0] for r in self.db.execute("SELECT user_id FROM assignments WHERE status='completed'")}
    def tree(self):
        delegate(self.db,self.task,1,2)
        delegate(self.db,self.task,2,3)
        delegate(self.db,self.task,2,4)
    def test_siblings_independent_and_propagate(self):
        self.tree(); complete(self.db,self.task,3); self.assertEqual(self.done(),{3})
        complete(self.db,self.task,4); self.assertEqual(self.done(),{1,2,3,4})
        self.assertEqual(complete(self.db,self.task,4),[])
        self.assertEqual(self.db.execute('SELECT status FROM task_status').fetchone()[0],'completed')
        self.assertEqual(self.db.execute("SELECT count(*) FROM notifications WHERE event_type='TASK_COMPLETED'").fetchone()[0],4)
    def test_ancestor_manual(self):
        self.tree(); complete(self.db,self.task,2); self.assertEqual(self.done(),{1,2,3,4})
    def test_root_manual(self):
        self.tree(); complete(self.db,self.task,1); self.assertEqual(self.done(),{1,2,3,4})
    def test_three_direct_children(self):
        for i in (2,3,4): delegate(self.db,self.task,1,i)
        complete(self.db,self.task,2); complete(self.db,self.task,3); self.assertEqual(self.done(),{2,3})
        complete(self.db,self.task,4); self.assertEqual(self.done(),{1,2,3,4})
    def test_other_branch_stays_open(self):
        delegate(self.db,self.task,1,2); delegate(self.db,self.task,1,3); delegate(self.db,self.task,2,4)
        complete(self.db,self.task,2); self.assertEqual(self.done(),{2,4})
    def test_invalid_assignments(self):
        delegate(self.db,self.task,1,2)
        for target in (1,2,0):
            with self.assertRaises(sqlite3.IntegrityError): delegate(self.db,self.task,2,target)
        with self.assertRaises(PermissionError): delegate(self.db,self.task,5,6)
        with self.assertRaises(PermissionError): complete(self.db,self.task,5)
        delegate(self.db,self.task,2,3); delegate(self.db,self.task,2,4)
        with self.assertRaises(sqlite3.IntegrityError): delegate(self.db,self.task,2,5)
        complete(self.db,self.task,2)
        with self.assertRaises(PermissionError): delegate(self.db,self.task,2,6)

if __name__=='__main__': unittest.main()
