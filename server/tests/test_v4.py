import tempfile,unittest
from pathlib import Path
from fastapi.testclient import TestClient
from main import make_app
from database import connect,initialize
from e2ee_client import mlkem, generate_mlkem_keypair, encrypt_task_for_upload

class V4Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.path=Path(self.tmp.name)/'db.sqlite';self.c=TestClient(make_app(self.path,'test-secret-which-is-at-least-32-bytes-long'));self.c.__enter__()
    def tearDown(self):
        self.c.__exit__(None,None,None);self.tmp.cleanup()
    def user(self,name,public=None):
        body={'name':name,'email':name+'@e.com','password':'a'}
        if public:body['public_key_b64']=public
        r=self.c.post('/auth/register',json=body);self.assertEqual(r.status_code,201,r.text);j=r.json();return j['user']['id'],{'Authorization':'Bearer '+j['access_token']}
    def test_password_change_and_delete(self):
        uid,h=self.user('Ana');other=self.c.post('/auth/login',json={'email':'ana@e.com','password':'a'}).json();oh={'Authorization':'Bearer '+other['access_token']}
        self.assertEqual(self.c.post('/profile/password',headers=h,json={'current_password':'bad','new_password':'b'}).status_code,400)
        self.assertEqual(self.c.post('/profile/password',headers=h,json={'current_password':'a','new_password':'b'}).status_code,200)
        self.assertEqual(self.c.get('/profile',headers=oh).status_code,401)
        self.assertEqual(self.c.post('/auth/login',json={'email':'ana@e.com','password':'a'}).status_code,401)
        self.assertEqual(self.c.post('/auth/login',json={'email':'ana@e.com','password':'b'}).status_code,200)
        self.assertEqual(self.c.post('/profile/delete',headers=h,json={'password':'wrong'}).status_code,400)
        self.assertEqual(self.c.post('/profile/delete',headers=h,json={'password':'b'}).status_code,200)
        self.assertEqual(self.c.get('/profile',headers=h).status_code,401)
        self.assertEqual(self.c.post('/auth/login',json={'email':'ana@e.com','password':'b'}).status_code,401)
        _,new=self.user('Ana');self.assertNotEqual(self.c.get('/profile',headers=new).json()['id'],uid)
    def test_group_remove_archive_and_named_audit(self):
        a,ha=self.user('Ana');b,hb=self.user('Bob');c,hc=self.user('Calin');gid=self.c.post('/groups',headers=ha,json={'name':'IT Team'}).json()['id'];p=f'/groups/{gid}'
        self.assertEqual(self.c.post(p+'/members',headers=ha,json={'user_id':b}).status_code,200)
        self.assertEqual(self.c.delete(p+'/members/'+str(b),headers=hb).status_code,403)
        self.assertEqual(self.c.delete(p+'/members/'+str(a),headers=ha).status_code,409)
        self.assertEqual(self.c.delete(p+'/members/'+str(b),headers=ha).status_code,200)
        self.assertEqual(self.c.get(p+'/members',headers=hb).status_code,403)
        self.assertEqual(self.c.delete(p,headers=hc).status_code,403)
        self.assertEqual(self.c.delete(p,headers=ha).status_code,200)
        self.assertEqual(self.c.get('/groups',headers=ha).json(),[])
        self.assertEqual(self.c.post(p+'/members',headers=ha,json={'user_id':c}).status_code,403)
        logs=self.c.get('/logs',headers=hc).json();self.assertTrue(any(x['actor_name']=='Ana' and x['action']=='GROUP_CREATED' and x['detail']=='IT Team' for x in logs));self.assertTrue(any(x['action']=='GROUP_MEMBER_REMOVED' and 'Bob' in x['detail'] for x in logs))
    @unittest.skipIf(mlkem is None, "Necesita cryptography cu ML-KEM")
    def test_notifications_and_active_account_guard(self):
        _,pa,_=generate_mlkem_keypair();_,pb,_=generate_mlkem_keypair();a,ha=self.user('Ana',pa);b,hb=self.user('Bob',pb);_,hc=self.user('Calin')
        gid=self.c.post('/groups',headers=hb,json={'name':'Team'}).json()['id'];body=encrypt_task_for_upload('Secret','description',a,pa,'2026-12-30',recipients={b:pb});body['initial_assignees'][0]['group_id']=gid
        r=self.c.post('/tasks',headers=ha,json=body);self.assertEqual(r.status_code,201,r.text);tid=r.json()['id']
        self.assertEqual(self.c.get('/notifications',headers=hb).json()[0]['actor_name'],'Ana')
        self.assertEqual(self.c.get('/sync',headers=hb).json()['notifications'][0]['actor_name'],'Ana')
        self.assertFalse(any(x.get('task_id')==tid for x in self.c.get('/logs',headers=hc).json()))
        self.assertEqual(self.c.delete('/groups/'+gid,headers=hb).status_code,200)
        self.assertEqual(self.c.get('/tasks/'+tid,headers=hb).status_code,200)
        self.assertEqual(self.c.post('/profile/delete',headers=hb,json={'password':'a'}).status_code,409)
        self.assertEqual(self.c.post('/tasks/'+tid+'/complete',headers=hb).status_code,200)
        self.assertEqual(self.c.post('/profile/delete',headers=hb,json={'password':'a'}).status_code,200)
        self.assertEqual(self.c.get('/tasks/'+tid,headers=ha).status_code,200)
    def test_migrate_v3(self):
        # Simulate the old schema without added columns.
        db=connect(Path(self.tmp.name)/'old.db');schema=(Path(__file__).resolve().parents[1]/'schema.sql').read_text();schema=schema.replace(' archived_at TEXT,\n','').replace(' actor_name TEXT,\n detail TEXT,\n','')+'\nPRAGMA user_version=3;';db.executescript(schema);db.execute("INSERT INTO users(name,email,password_hash) VALUES('Old','old@e.com','hash')");initialize(db);initialize(db);self.assertEqual(db.execute('PRAGMA user_version').fetchone()[0],4);self.assertEqual(db.execute("SELECT name FROM users WHERE email='old@e.com'").fetchone()[0],'Old');db.close()
