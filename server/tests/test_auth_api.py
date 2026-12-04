import tempfile
import unittest
from pathlib import Path
from fastapi.testclient import TestClient
from main import make_app
from database import connect

class AuthTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.path=Path(self.temp.name)/'test.db'
        self.client=TestClient(make_app(self.path,'test-secret-which-is-at-least-32-bytes-long'))
        self.client.__enter__()
    def tearDown(self):
        self.client.__exit__(None,None,None);self.temp.cleanup()
    def register(self,email='x@example.com',name='X'):
        r=self.client.post('/auth/register',json={'email':email,'name':name,'password':'a-strong-password'});self.assertEqual(r.status_code,201,r.text);return r.json()
    def h(self,t): return {'Authorization':'Bearer '+t['access_token']}
    def test_registration_login_hash(self):
        t=self.register('X@Example.com'); self.assertEqual(t['user']['email'],'x@example.com')
        db=connect(self.path)
        try:
            row=db.execute('SELECT password_hash FROM users WHERE id=?',(t['user']['id'],)).fetchone()
            self.assertTrue(row[0].startswith('$argon2id$'))
        finally: db.close()
        self.assertEqual(self.client.post('/auth/register',json={'email':'x@example.com','name':'X','password':'a-strong-password'}).status_code,409)
        self.assertEqual(self.client.post('/auth/login',json={'email':'x@example.com','password':'wrong'}).status_code,401)
        self.assertEqual(self.client.post('/auth/login',json={'email':'x@example.com','password':'a-strong-password'}).status_code,200)
    def test_auth_required_and_tampered(self):
        self.assertEqual(self.client.get('/profile').status_code,401)
        t=self.register();self.assertEqual(self.client.get('/profile',headers=self.h(t)).status_code,200)
        token=t['access_token']; parts=token.split('.'); parts[2]=('A' if parts[2][0]!='A' else 'B')+parts[2][1:]
        self.assertEqual(self.client.get('/profile',headers={'Authorization':'Bearer '+'.'.join(parts)}).status_code,401)
    def test_refresh_rotation_logout(self):
        t=self.register();r=self.client.post('/auth/refresh',json={'refresh_token':t['refresh_token']});self.assertEqual(r.status_code,200);n=r.json()
        self.assertEqual(self.client.post('/auth/refresh',json={'refresh_token':t['refresh_token']}).status_code,401)
        self.assertEqual(self.client.get('/profile',headers=self.h(t)).status_code,401)
        self.assertEqual(self.client.post('/auth/logout',headers=self.h(n)).status_code,200)
        self.assertEqual(self.client.get('/profile',headers=self.h(n)).status_code,401)
        self.assertEqual(self.client.post('/auth/refresh',json={'refresh_token':n['refresh_token']}).status_code,401)
    def test_profile_and_filters(self):
        x=self.register();y=self.register('y@example.com','Y');z=self.register('z@example.com','Z')
        d=next(i['id'] for i in self.client.get('/departments',headers=self.h(x)).json() if i['name']=='IT')
        role=next(i['id'] for i in self.client.get('/roles',headers=self.h(x)).json() if i['name']=='Developer')
        r=self.client.patch('/profile',headers=self.h(y),json={'name':'Y Updated','department_id':d,'job_role_id':role});self.assertEqual(r.status_code,200);self.assertEqual(r.json()['department'],'IT')
        self.assertEqual(self.client.patch('/profile',headers=self.h(z),json={'department_id':d}).status_code,200)
        r=self.client.get(f'/users?department_id={d}&role_id={role}',headers=self.h(x));self.assertEqual([u['name'] for u in r.json()],['Y Updated']);self.assertNotIn('password_hash',r.json()[0])
        self.assertEqual(len(self.client.get(f'/users?department_id={d}',headers=self.h(x)).json()),2)
        self.assertEqual(self.client.patch('/profile',headers=self.h(y),json={'department_id':999}).status_code,422)
        self.assertEqual(self.client.patch('/profile',headers=self.h(y),json={'id':0}).status_code,422)
        self.assertEqual(self.client.patch('/profile',headers=self.h(y),json={'department_id':None}).json()['department_id'],None)
        self.assertEqual(self.client.get('/profile',headers=self.h(x)).json()['name'],'X')
        self.assertEqual(self.client.put('/profile',headers=self.h(x),json={'name':'X Updated','department_id':d,'job_role_id':role}).json()['name'],'X Updated')
    def test_audit_and_no_agent(self):
        x=self.register();self.client.patch('/profile',headers=self.h(x),json={'name':'New'});self.client.post('/auth/logout',headers=self.h(x))
        db=connect(self.path)
        try: self.assertEqual([r[0] for r in db.execute('SELECT action FROM audit_logs ORDER BY id')],['REGISTER','PROFILE_UPDATED','LOGOUT'])
        finally: db.close()
        self.assertEqual(self.client.post('/auth/login',json={'email':'agent@example.com','password':'whatever'}).status_code,401)
