"""Database layer for CodeQuest DarkVeb (Stage 4: E2EE AES-256-GCM + ML-KEM KEK envelope).
The server never decrypts task payloads or ML-KEM wrapped DEK envelopes; it enforces
identity, assignment authorization, delegation limits, and append-only auditing.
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


def _apply_common_v3_triggers(db):
    db.execute('DROP TRIGGER IF EXISTS assignment_structure_immutable')
    db.execute(
        """
        CREATE TRIGGER IF NOT EXISTS assignment_structure_immutable
        BEFORE UPDATE OF task_id,user_id,parent_id,target_group_id,wrapped_dek ON assignments
        BEGIN
            SELECT RAISE(ABORT,'assignment topology and wrapped_dek are immutable');
        END;
        """
    )
    db.execute('CREATE INDEX IF NOT EXISTS audit_logs_task_idx ON audit_logs(task_id, id)')
    db.execute('CREATE INDEX IF NOT EXISTS audit_logs_actor_idx ON audit_logs(actor_id, id)')
    db.execute(
        """
        CREATE TRIGGER IF NOT EXISTS audit_logs_no_update BEFORE UPDATE ON audit_logs
        BEGIN
            SELECT RAISE(ABORT,'audit_logs is append-only (UPDATE forbidden)');
        END;
        """
    )
    db.execute(
        """
        CREATE TRIGGER IF NOT EXISTS audit_logs_no_delete BEFORE DELETE ON audit_logs
        BEGIN
            SELECT RAISE(ABORT,'audit_logs is append-only (DELETE forbidden)');
        END;
        """
    )


def _migrate_v1_to_v3(db):
    """In-place migration from schema v1 (no E2EE keys) directly to v3 (ML-KEM)."""
    user_cols = {r['name'] for r in db.execute('PRAGMA table_info(users)')}
    assign_cols = {r['name'] for r in db.execute('PRAGMA table_info(assignments)')}
    with transaction(db):
        if 'public_key_der' not in user_cols:
            db.execute(
                'ALTER TABLE users ADD COLUMN public_key_der BLOB '
                'CHECK(public_key_der IS NULL OR length(public_key_der) IN (1206, 1590))'
            )
        if 'public_key_fingerprint' not in user_cols:
            db.execute('ALTER TABLE users ADD COLUMN public_key_fingerprint TEXT')
        if 'public_key_updated_at' not in user_cols:
            db.execute('ALTER TABLE users ADD COLUMN public_key_updated_at TEXT')
        if 'wrapped_dek' not in assign_cols:
            db.execute(
                'ALTER TABLE assignments ADD COLUMN wrapped_dek BLOB '
                'CHECK(wrapped_dek IS NULL OR length(wrapped_dek) IN (1148, 1628))'
            )
        _apply_common_v3_triggers(db)
        db.execute('PRAGMA user_version=3')


def _migrate_v2_to_v3(db):
    """Migrate from schema v2 (RSA-OAEP) to v3 (ML-KEM-768/1024).
    Rejects migration if legacy RSA keys or RSA wrapped_deks are still present so no data is silently lost.
    """
    legacy_keys = db.execute(
        'SELECT count(*) FROM users WHERE public_key_der IS NOT NULL AND length(public_key_der) NOT IN (1206, 1590)'
    ).fetchone()[0]
    legacy_deks = db.execute(
        'SELECT count(*) FROM assignments WHERE wrapped_dek IS NOT NULL AND length(wrapped_dek) NOT IN (1148, 1628)'
    ).fetchone()[0]
    if legacy_keys or legacy_deks:
        raise ValueError(
            'Baza v2 contine chei sau wrapped_dek RSA. Porneste cu un server.db nou pentru ML-KEM sau migreaza explicit task-urile.'
        )

    db.execute('PRAGMA foreign_keys=OFF')
    try:
        with transaction(db):
            db.execute('DROP VIEW IF EXISTS task_status')
            db.execute('DROP TRIGGER IF EXISTS assignment_insert_guard')
            db.execute('DROP TRIGGER IF EXISTS assignment_structure_immutable')
            db.execute(
                """
                CREATE TABLE assignments_v3 (
                 id INTEGER PRIMARY KEY,
                 task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
                 user_id INTEGER NOT NULL REFERENCES users(id),
                 parent_id INTEGER,
                 target_group_id TEXT REFERENCES groups(id),
                 wrapped_dek BLOB CHECK(wrapped_dek IS NULL OR length(wrapped_dek) IN (1148, 1628)),
                 status TEXT NOT NULL DEFAULT 'in_progress' CHECK(status IN ('in_progress','completed')),
                 completion_reason TEXT CHECK(completion_reason IN ('manual','ancestor','children')),
                 completed_by INTEGER REFERENCES users(id),
                 completed_at TEXT,
                 created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                 UNIQUE(task_id,user_id), UNIQUE(task_id,id),
                 FOREIGN KEY(task_id,parent_id) REFERENCES assignments_v3(task_id,id) ON DELETE CASCADE,
                 CHECK ((status='in_progress' AND completion_reason IS NULL AND completed_by IS NULL AND completed_at IS NULL)
                     OR (status='completed' AND completion_reason IS NOT NULL AND completed_by IS NOT NULL AND completed_at IS NOT NULL)),
                 CHECK(parent_id IS NULL OR parent_id<>id)
                )
                """
            )
            db.execute(
                """
                INSERT INTO assignments_v3(id,task_id,user_id,parent_id,target_group_id,wrapped_dek,status,completion_reason,completed_by,completed_at,created_at)
                SELECT id,task_id,user_id,parent_id,target_group_id,wrapped_dek,status,completion_reason,completed_by,completed_at,created_at
                FROM assignments
                """
            )
            db.execute('DROP TABLE assignments')
            db.execute('ALTER TABLE assignments_v3 RENAME TO assignments')
            db.execute('CREATE UNIQUE INDEX IF NOT EXISTS one_task_root ON assignments(task_id) WHERE parent_id IS NULL')
            db.execute('CREATE INDEX IF NOT EXISTS assignments_user_idx ON assignments(user_id,status)')
            db.execute('CREATE INDEX IF NOT EXISTS assignments_parent_idx ON assignments(task_id,parent_id)')
            db.execute(
                """
                CREATE TRIGGER IF NOT EXISTS assignment_insert_guard BEFORE INSERT ON assignments
                BEGIN
                 SELECT CASE WHEN NEW.status<>'in_progress' THEN RAISE(ABORT,'new assignment must be in progress') END;
                 SELECT CASE WHEN NEW.parent_id IS NULL AND NEW.user_id<>(SELECT creator_id FROM tasks WHERE id=NEW.task_id)
                  THEN RAISE(ABORT,'root must be task creator') END;
                 SELECT CASE WHEN NEW.parent_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM assignments WHERE id=NEW.parent_id AND task_id=NEW.task_id AND status='in_progress')
                  THEN RAISE(ABORT,'parent must exist and be active') END;
                 SELECT CASE WHEN NEW.parent_id IS NOT NULL AND (SELECT count(*) FROM assignments WHERE task_id=NEW.task_id AND parent_id IS NOT NULL)>=3
                  THEN RAISE(ABORT,'maximum three delegations') END;
                 SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM users WHERE id=NEW.user_id AND active=1)
                  THEN RAISE(ABORT,'inactive recipient') END;
                END;
                """
            )
            db.execute(
                """
                CREATE VIEW IF NOT EXISTS task_status AS
                 SELECT t.id AS task_id, a.status FROM tasks t JOIN assignments a ON a.task_id=t.id AND a.parent_id IS NULL;
                """
            )
            _apply_common_v3_triggers(db)
            db.execute('PRAGMA user_version=3')
    finally:
        db.execute('PRAGMA foreign_keys=ON')


def initialize(db):
    db.execute('PRAGMA journal_mode=WAL')
    version = db.execute('PRAGMA user_version').fetchone()[0]
    if version in (0, 3, 4):
        db.executescript('BEGIN IMMEDIATE;\n' + (HERE / 'schema.sql').read_text(encoding='utf-8') + '\nCOMMIT;')
    elif version == 1:
        _migrate_v1_to_v3(db)
    elif version == 2:
        _migrate_v2_to_v3(db)
    else:
        raise ValueError(f'Unsupported schema version: {version}')
    # Additive migration; existing ciphertext, IDs and keys are retained.
    with transaction(db):
        for table, column, definition in [('groups','archived_at','TEXT'), ('audit_logs','actor_name','TEXT'), ('audit_logs','detail','TEXT'), ('notifications','actor_name','TEXT')]:
            if column not in {r[1] for r in db.execute(f'PRAGMA table_info({table})')}:
                db.execute(f'ALTER TABLE {table} ADD COLUMN {column} {definition}')
        db.execute('PRAGMA user_version=4')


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


def audit(db, actor, action, task, assignment=None, detail=None):
    user = db.execute('SELECT name FROM users WHERE id=?', (actor,)).fetchone()
    if detail is None and assignment is not None:
        target = db.execute('SELECT u.name FROM assignments a JOIN users u ON u.id=a.user_id WHERE a.id=?', (assignment,)).fetchone()
        if target and (action == 'TASK_DELEGATED' or action.startswith('ASSIGNMENT_COMPLETED')):
            detail = 'Destinatar: ' + target[0]
    db.execute(
        'INSERT INTO audit_logs(actor_id,action,task_id,assignment_id,actor_name,detail) VALUES(?,?,?,?,?,?)',
        (actor, action, task, assignment, user[0] if user else None, detail),
    )


def set_public_key(db, user_id, public_key_der: bytes, fingerprint: str):
    ts = now()
    with transaction(db):
        existing = db.execute('SELECT public_key_der FROM users WHERE id=? AND active=1',(user_id,)).fetchone()
        if existing and existing[0] is not None:
            if existing[0] != public_key_der:
                raise ValueError('Cheia publica este deja asociata contului; inlocuirea necesita migrare explicita')
            return db.execute('SELECT public_key_updated_at FROM users WHERE id=?',(user_id,)).fetchone()[0]
        cur = db.execute(
            """
            UPDATE users
            SET public_key_der=?, public_key_fingerprint=?, public_key_updated_at=?, updated_at=?
            WHERE id=? AND active=1
            """,
            (public_key_der, fingerprint, ts, ts, user_id),
        )
        if cur.rowcount != 1:
            raise LookupError('Active user not found')
        audit(db, user_id, 'PUBLIC_KEY_UPDATED', None)
    return ts


def create_task(
    db,
    actor,
    ciphertext,
    nonce,
    deadline,
    *,
    task_id=None,
    key_version=1,
    department_id=None,
    role_id=None,
    wrapped_dek=None,
    initial_delegates=None,
):
    """Accept already-encrypted AES-256-GCM payload bytes and ML-KEM wrapped DEK envelopes.
    initial_delegates: optional iterable of (recipient_user_id, recipient_mlkem_envelope_bytes).
    """
    task_id = task_id or str(uuid.uuid4())
    with transaction(db):
        db.execute(
            """
            INSERT INTO tasks(id,creator_id,payload_ciphertext,nonce,key_version,deadline,required_department_id,required_role_id)
            VALUES(?,?,?,?,?,?,?,?)
            """,
            (task_id, actor, ciphertext, nonce, key_version, deadline, department_id, role_id),
        )
        root_node = db.execute(
            'INSERT INTO assignments(task_id,user_id,wrapped_dek) VALUES(?,?,?)',
            (task_id, actor, wrapped_dek),
        ).lastrowid
        audit(db, actor, 'TASK_CREATED', task_id, root_node)

        if initial_delegates:
            for entry in initial_delegates:
                recipient_id, recipient_wrapped_dek = entry[:2]
                group_id = entry[2] if len(entry) > 2 else None
                check_group(db, group_id, recipient_id)
                child_node = db.execute(
                    'INSERT INTO assignments(task_id,user_id,parent_id,wrapped_dek,target_group_id) VALUES(?,?,?,?,?)',
                    (task_id, recipient_id, root_node, recipient_wrapped_dek, group_id),
                ).lastrowid
                audit(db, actor, 'TASK_DELEGATED', task_id, child_node)
                db.execute(
                    'INSERT INTO notifications(user_id,task_id,event_type,actor_id,actor_name) VALUES(?,?,?,?,(SELECT name FROM users WHERE id=?))',
                    (recipient_id, task_id, 'TASK_ASSIGNED', actor, actor),
                )
    return task_id


def bump(db, task_id):
    db.execute('UPDATE tasks SET revision=revision+1,updated_at=? WHERE id=?', (now(), task_id))


def check_group(db, group_id, recipient):
    if group_id is not None and not db.execute("SELECT 1 FROM group_members m JOIN groups g ON g.id=m.group_id WHERE m.group_id=? AND m.user_id=? AND m.membership_role='leader' AND g.archived_at IS NULL",(group_id,recipient)).fetchone():
        raise sqlite3.IntegrityError('recipient must be group leader')


def delegate(db, task_id, actor, recipient, *, wrapped_dek=None, group_id=None):
    with transaction(db):
        parent = db.execute(
            "SELECT id FROM assignments WHERE task_id=? AND user_id=? AND status='in_progress'",
            (task_id, actor),
        ).fetchone()
        if parent is None:
            raise PermissionError('No active assignment for actor')
        check_group(db, group_id, recipient)
        node = db.execute(
            'INSERT INTO assignments(task_id,user_id,parent_id,wrapped_dek,target_group_id) VALUES(?,?,?,?,?)',
            (task_id, recipient, parent['id'], wrapped_dek, group_id),
        ).lastrowid
        bump(db, task_id)
        audit(db, actor, 'TASK_DELEGATED', task_id, node)
        db.execute(
            'INSERT INTO notifications(user_id,task_id,event_type,actor_id,actor_name) VALUES(?,?,?,?,(SELECT name FROM users WHERE id=?))',
            (recipient, task_id, 'TASK_ASSIGNED', actor, actor),
        )
    return node


def get_task_for_user(db, task_id, user_id):
    """Return task + ONLY the requesting user's ML-KEM wrapped_dek envelope, or None if unauthorized."""
    row = db.execute(
        """
        SELECT t.id, t.creator_id, t.payload_ciphertext, t.nonce, t.key_version,
               t.deadline, t.revision, t.required_department_id, t.required_role_id,
               t.created_at, t.updated_at, ts.status AS task_status,
               a.id AS my_assignment_id, a.user_id AS my_user_id, a.parent_id AS my_parent_id,
               a.wrapped_dek AS my_wrapped_dek, a.status AS my_status,
               a.completion_reason AS my_completion_reason, a.completed_at AS my_completed_at
        FROM tasks t
        JOIN assignments a ON a.task_id = t.id AND a.user_id = ?
        JOIN task_status ts ON ts.task_id = t.id
        WHERE t.id = ?
        """,
        (user_id, task_id),
    ).fetchone()
    if row is None:
        return None
    participants = db.execute(
        """
        SELECT a.id AS assignment_id, a.user_id, u.name AS user_name,
               a.parent_id, a.target_group_id, a.status, a.completion_reason, a.completed_by, a.completed_at
        FROM assignments a
        JOIN users u ON u.id = a.user_id
        WHERE a.task_id = ?
        ORDER BY a.id
        """,
        (task_id,),
    ).fetchall()
    return dict(row), [dict(p) for p in participants]


def list_tasks_for_user(db, user_id, *, status=None, limit=50, offset=0):
    sql = """
        SELECT t.id, t.creator_id, t.payload_ciphertext, t.nonce, t.key_version,
               t.deadline, t.revision, t.required_department_id, t.required_role_id,
               t.created_at, t.updated_at, ts.status AS task_status,
               a.id AS my_assignment_id, a.user_id AS my_user_id, a.parent_id AS my_parent_id,
               a.wrapped_dek AS my_wrapped_dek, a.status AS my_status
        FROM tasks t
        JOIN assignments a ON a.task_id = t.id AND a.user_id = ?
        JOIN task_status ts ON ts.task_id = t.id
    """
    args = [user_id]
    if status is not None:
        sql += ' WHERE a.status = ?'
        args.append(status)
    sql += ' ORDER BY t.updated_at DESC, t.id LIMIT ? OFFSET ?'
    args.extend([limit, offset])
    return [dict(r) for r in db.execute(sql, args).fetchall()]


def complete(db, task_id, actor):
    """Manual completion closes own subtree; propagate upward only when all children complete."""
    with transaction(db):
        nodes = {r['id']: dict(r) for r in db.execute('SELECT * FROM assignments WHERE task_id=?', (task_id,))}
        own = next((r for r in nodes.values() if r['user_id'] == actor), None)
        if own is None:
            raise PermissionError('No assignment for actor')
        if own['status'] == 'completed':
            return []  # idempotent
        children = {i: [] for i in nodes}
        for i, row in nodes.items():
            if row['parent_id'] is not None:
                children[row['parent_id']].append(i)
        changed = []
        ts = now()

        def finish(i, reason):
            row = nodes[i]
            if row['status'] == 'completed':
                return
            row['status'] = 'completed'
            db.execute(
                "UPDATE assignments SET status='completed',completion_reason=?,completed_by=?,completed_at=? WHERE id=?",
                (reason, actor, ts, i),
            )
            changed.append(row['user_id'])
            audit(db, actor, 'ASSIGNMENT_COMPLETED_' + reason.upper(), task_id, i)

        def descend(i, reason):
            finish(i, reason)
            for child in children[i]:
                descend(child, 'ancestor')

        descend(own['id'], 'manual')
        parent = own['parent_id']
        while parent is not None:
            if not all(nodes[c]['status'] == 'completed' for c in children[parent]):
                break
            finish(parent, 'children')
            parent = nodes[parent]['parent_id']
        bump(db, task_id)
        root = next(r for r in nodes.values() if r['parent_id'] is None)
        event = 'TASK_COMPLETED' if root['status'] == 'completed' else 'ASSIGNMENT_PROGRESS'
        db.executemany(
            'INSERT INTO notifications(user_id,task_id,event_type,actor_id,actor_name) VALUES(?,?,?,?,(SELECT name FROM users WHERE id=?))',
            [(r['user_id'], task_id, event, actor, actor) for r in nodes.values()],
        )
    return changed


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Initialize local server database')
    parser.add_argument('--db', type=Path, default=HERE / 'server.db')
    args = parser.parse_args()
    db = connect(args.db)
    try:
        initialize(db)
        print(f'Database initialized: {args.db.resolve()}')
    finally:
        db.close()
