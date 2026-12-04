"""Database foundation; call service functions only after authenticating the actor.
No HTTP API or password registration is provided in this step.
"""
import argparse
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent


def connect(path=HERE / 'server.db'):
    db = sqlite3.connect(path, isolation_level=None, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    return db


def initialize(db):
    version = db.execute('PRAGMA user_version').fetchone()[0]
    if version not in (0, 1):
        raise ValueError('Unsupported schema version')
    db.executescript('BEGIN IMMEDIATE;\n' + (HERE / 'schema.sql').read_text(encoding='utf-8') + '\nCOMMIT;')


@contextmanager
def transaction(db):
    db.execute('BEGIN IMMEDIATE')
    try:
        yield
        db.commit()
    except BaseException:
        db.rollback()
        raise


def now():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds')


def audit(db, actor, action, task, assignment=None):
    db.execute('INSERT INTO audit_logs(actor_id,action,task_id,assignment_id) VALUES(?,?,?,?)',
               (actor, action, task, assignment))


def create_task(db, actor, ciphertext, nonce, deadline, *, task_id=None, key_version=1, department_id=None, role_id=None):
    """Accept already encrypted title/description. Future API must validate input."""
    task_id = task_id or str(uuid.uuid4())
    with transaction(db):
        db.execute('''INSERT INTO tasks(id,creator_id,payload_ciphertext,nonce,key_version,deadline,required_department_id,required_role_id)
                      VALUES(?,?,?,?,?,?,?,?)''', (task_id, actor, ciphertext, nonce, key_version, deadline, department_id, role_id))
        node = db.execute('INSERT INTO assignments(task_id,user_id) VALUES(?,?)', (task_id, actor)).lastrowid
        audit(db, actor, 'TASK_CREATED', task_id, node)
    return task_id


def bump(db, task_id):
    db.execute('UPDATE tasks SET revision=revision+1,updated_at=? WHERE id=?', (now(), task_id))


def delegate(db, task_id, actor, recipient):
    with transaction(db):
        parent = db.execute('SELECT id FROM assignments WHERE task_id=? AND user_id=? AND status=\'in_progress\'', (task_id, actor)).fetchone()
        if parent is None:
            raise PermissionError('No active assignment for actor')
        node = db.execute('INSERT INTO assignments(task_id,user_id,parent_id) VALUES(?,?,?)', (task_id, recipient, parent['id'])).lastrowid
        bump(db, task_id)
        audit(db, actor, 'TASK_DELEGATED', task_id, node)
        db.execute('INSERT INTO notifications(user_id,task_id,event_type,actor_id) VALUES(?,?,?,?)', (recipient, task_id, 'TASK_ASSIGNED', actor))
    return node


def complete(db, task_id, actor):
    """Manual completion closes own subtree; propagate upward only when all children complete."""
    with transaction(db):
        nodes = {r['id']: dict(r) for r in db.execute('SELECT * FROM assignments WHERE task_id=?', (task_id,))}
        own = next((r for r in nodes.values() if r['user_id']==actor), None)
        if own is None:
            raise PermissionError('No assignment for actor')
        if own['status']=='completed':
            return []  # idempotent
        children = {i: [] for i in nodes}
        for i, row in nodes.items():
            if row['parent_id'] is not None:
                children[row['parent_id']].append(i)
        changed = []
        ts = now()
        def finish(i, reason):
            row = nodes[i]
            if row['status']=='completed':
                return
            row['status']='completed'
            db.execute('UPDATE assignments SET status=\'completed\',completion_reason=?,completed_by=?,completed_at=? WHERE id=?', (reason,actor,ts,i))
            changed.append(row['user_id'])
            audit(db, actor, 'ASSIGNMENT_COMPLETED_'+reason.upper(), task_id, i)
        def descend(i, reason):
            finish(i, reason)
            for child in children[i]:
                descend(child, 'ancestor')
        descend(own['id'], 'manual')
        parent = own['parent_id']
        while parent is not None:
            if not all(nodes[c]['status']=='completed' for c in children[parent]):
                break
            finish(parent, 'children')
            parent=nodes[parent]['parent_id']
        bump(db, task_id)
        root=next(r for r in nodes.values() if r['parent_id'] is None)
        event='TASK_COMPLETED' if root['status']=='completed' else 'ASSIGNMENT_PROGRESS'
        db.executemany('INSERT INTO notifications(user_id,task_id,event_type,actor_id) VALUES(?,?,?,?)',
                       [(r['user_id'], task_id, event, actor) for r in nodes.values()])
    return changed


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description='Initialize local server database')
    parser.add_argument('--db', type=Path, default=HERE/'server.db')
    args=parser.parse_args()
    db=connect(args.db)
    try:
        initialize(db)
        print(f'Database initialized: {args.db.resolve()}')
    finally:
        db.close()
