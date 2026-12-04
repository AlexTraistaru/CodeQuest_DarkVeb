PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS departments (
 id INTEGER PRIMARY KEY,
 name TEXT NOT NULL UNIQUE COLLATE NOCASE
);
CREATE TABLE IF NOT EXISTS job_roles (
 id INTEGER PRIMARY KEY,
 name TEXT NOT NULL UNIQUE COLLATE NOCASE
);
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY CHECK(id >= 0),
 name TEXT NOT NULL,
 email TEXT UNIQUE COLLATE NOCASE,
 password_hash TEXT,
 department_id INTEGER REFERENCES departments(id),
 job_role_id INTEGER REFERENCES job_roles(id),
 kind TEXT NOT NULL DEFAULT 'human' CHECK(kind IN ('human','agent')),
 active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
 public_key_der BLOB CHECK(public_key_der IS NULL OR length(public_key_der) IN (1206, 1590)),
 public_key_fingerprint TEXT,
 public_key_updated_at TEXT,
 created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
 updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
 CHECK ((id=0 AND kind='agent' AND email IS NULL AND password_hash IS NULL)
     OR (id>0 AND kind='human' AND email IS NOT NULL AND password_hash IS NOT NULL)),
 CHECK ((public_key_der IS NULL AND public_key_fingerprint IS NULL AND public_key_updated_at IS NULL)
     OR (public_key_der IS NOT NULL AND length(public_key_fingerprint)=64 AND public_key_updated_at IS NOT NULL))
);
INSERT OR IGNORE INTO users(id,name,kind,active) VALUES(0,'AI Agent','agent',0);
INSERT OR IGNORE INTO departments(name) VALUES('IT'),('HR'),('Finance'),('Marketing'),('Operations');
INSERT OR IGNORE INTO job_roles(name) VALUES('Developer'),('Tester'),('Team Lead'),('Analyst'),('Designer');
CREATE INDEX IF NOT EXISTS user_profile_idx ON users(department_id,job_role_id,active);

CREATE TABLE IF NOT EXISTS groups (
 id TEXT PRIMARY KEY NOT NULL,
 name TEXT NOT NULL,
 creator_id INTEGER NOT NULL REFERENCES users(id),
 archived_at TEXT,
 created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE TABLE IF NOT EXISTS group_members (
 group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
 user_id INTEGER NOT NULL REFERENCES users(id),
 membership_role TEXT NOT NULL CHECK(membership_role IN ('leader','member')),
 PRIMARY KEY(group_id,user_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS one_group_leader ON group_members(group_id) WHERE membership_role='leader';

CREATE TABLE IF NOT EXISTS tasks (
 id TEXT PRIMARY KEY NOT NULL,
 creator_id INTEGER NOT NULL REFERENCES users(id),
 group_id TEXT REFERENCES groups(id),
 required_department_id INTEGER REFERENCES departments(id),
 required_role_id INTEGER REFERENCES job_roles(id),
 parent_task_id TEXT REFERENCES tasks(id),
 payload_ciphertext BLOB NOT NULL CHECK(length(payload_ciphertext)>=16),
 nonce BLOB NOT NULL CHECK(length(nonce)=12),
 key_version INTEGER NOT NULL DEFAULT 1 CHECK(key_version>0),
 deadline TEXT NOT NULL,
 revision INTEGER NOT NULL DEFAULT 1 CHECK(revision>0),
 created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
 updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS assignments (
 id INTEGER PRIMARY KEY,
 task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
 user_id INTEGER NOT NULL REFERENCES users(id),
 parent_id INTEGER,
 target_group_id TEXT REFERENCES groups(id),
 -- ML-KEM envelope: kem_ciphertext (1088B or 1568B) || dek_nonce (12B) || AES-256-GCM(KEK, DEK) (48B)
 wrapped_dek BLOB CHECK(wrapped_dek IS NULL OR length(wrapped_dek) IN (1148, 1628)),
 status TEXT NOT NULL DEFAULT 'in_progress' CHECK(status IN ('in_progress','completed')),
 completion_reason TEXT CHECK(completion_reason IN ('manual','ancestor','children')),
 completed_by INTEGER REFERENCES users(id),
 completed_at TEXT,
 created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
 UNIQUE(task_id,user_id), UNIQUE(task_id,id),
 FOREIGN KEY(task_id,parent_id) REFERENCES assignments(task_id,id) ON DELETE CASCADE,
 CHECK ((status='in_progress' AND completion_reason IS NULL AND completed_by IS NULL AND completed_at IS NULL)
     OR (status='completed' AND completion_reason IS NOT NULL AND completed_by IS NOT NULL AND completed_at IS NOT NULL)),
 CHECK(parent_id IS NULL OR parent_id<>id)
);
CREATE UNIQUE INDEX IF NOT EXISTS one_task_root ON assignments(task_id) WHERE parent_id IS NULL;
CREATE INDEX IF NOT EXISTS assignments_user_idx ON assignments(user_id,status);
CREATE INDEX IF NOT EXISTS assignments_parent_idx ON assignments(task_id,parent_id);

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

CREATE TRIGGER IF NOT EXISTS assignment_structure_immutable
BEFORE UPDATE OF task_id,user_id,parent_id,target_group_id,wrapped_dek ON assignments
BEGIN
 SELECT RAISE(ABORT,'assignment topology and wrapped_dek are immutable');
END;

CREATE VIEW IF NOT EXISTS task_status AS
 SELECT t.id AS task_id, a.status FROM tasks t JOIN assignments a ON a.task_id=t.id AND a.parent_id IS NULL;

CREATE TABLE IF NOT EXISTS notifications (
 id INTEGER PRIMARY KEY,
 user_id INTEGER NOT NULL REFERENCES users(id),
 task_id TEXT REFERENCES tasks(id) ON DELETE CASCADE,
 event_type TEXT NOT NULL,
 actor_id INTEGER REFERENCES users(id),
 actor_name TEXT,
 created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
 read_at TEXT
);
CREATE INDEX IF NOT EXISTS notifications_user_idx ON notifications(user_id,read_at);

CREATE TABLE IF NOT EXISTS audit_logs (
 id INTEGER PRIMARY KEY,
 actor_id INTEGER REFERENCES users(id),
 action TEXT NOT NULL,
 task_id TEXT,
 assignment_id INTEGER,
 actor_name TEXT,
 detail TEXT,
 created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX IF NOT EXISTS audit_logs_task_idx ON audit_logs(task_id, id);
CREATE INDEX IF NOT EXISTS audit_logs_actor_idx ON audit_logs(actor_id, id);

CREATE TRIGGER IF NOT EXISTS audit_logs_no_update BEFORE UPDATE ON audit_logs
BEGIN
 SELECT RAISE(ABORT,'audit_logs is append-only (UPDATE forbidden)');
END;

CREATE TRIGGER IF NOT EXISTS audit_logs_no_delete BEFORE DELETE ON audit_logs
BEGIN
 SELECT RAISE(ABORT,'audit_logs is append-only (DELETE forbidden)');
END;

CREATE TABLE IF NOT EXISTS sessions (
 id TEXT PRIMARY KEY NOT NULL,
 user_id INTEGER NOT NULL REFERENCES users(id),
 refresh_token_hash TEXT NOT NULL UNIQUE,
 expires_at TEXT NOT NULL,
 revoked_at TEXT
);

