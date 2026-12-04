import tempfile,unittest,uuid
from pathlib import Path
from fastapi.testclient import TestClient
from main import make_app
from e2ee_client import mlkem, generate_mlkem_keypair, encrypt_task_for_upload, decrypt_task_from_server, rewrap_dek_for_delegate, unwrap_dek, _payload_aad
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import base64,os,json

@unittest.skipIf(mlkem is None, "Necesita cryptography cu ML-KEM")
class IntegratedTests(unittest.TestCase):
    def test_group_edit_delete_and_sync(self):
        with tempfile.TemporaryDirectory() as tmp, TestClient(make_app(Path(tmp)/'test.db','test-secret-which-is-at-least-32-bytes-long')) as c:
            def user(name):
                private,public,fp=generate_mlkem_keypair()
                r=c.post('/auth/register',json={'name':name,'email':name+'@e.com','password':'a','public_key_b64':public})
                self.assertEqual(r.status_code,201,r.text)
                j=r.json();return j['user']['id'],{'Authorization':'Bearer '+j['access_token']},private,public
            x,hx,kx,px=user('X');y,hy,ky,py=user('Y');z,hz,kz,pz=user('Z');t,ht,kt,pt=user('T')
            group=c.post('/groups',headers=hy,json={'name':'IT Team'});self.assertEqual(group.status_code,201);gid=group.json()['id']
            self.assertEqual(c.post(f'/groups/{gid}/members',headers=hy,json={'user_id':z}).status_code,200)
            self.assertEqual(c.post(f'/groups/{gid}/members',headers=hx,json={'user_id':t}).status_code,403)
            self.assertEqual(len(c.get(f'/groups/{gid}/members',headers=hz).json()),2)
            body=encrypt_task_for_upload('Secret','description',x,px,'2026-12-30',recipients={y:py});body['initial_assignees'][0]['group_id']=gid
            r=c.post('/tasks',headers=hx,json=body);self.assertEqual(r.status_code,201,r.text);task=r.json();tid=task['id']
            ytask=c.get('/sync',headers=hy).json()['tasks'][0];self.assertEqual(decrypt_task_from_server(ytask,ky)['title'],'Secret')
            self.assertEqual(ytask['participants'][1]['target_group_id'],gid)
            for uid,pub in [(z,pz),(t,pt)]:
                rr=c.post(f'/tasks/{tid}/delegate',headers=hy,json={'recipient_id':uid,'wrapped_dek_b64':rewrap_dek_for_delegate(ytask['wrapped_dek_b64'],ky,task_id=tid,my_user_id=y,recipient_id=uid,recipient_public_key_b64=pub)})
                self.assertEqual(rr.status_code,201,rr.text)
            latest=c.get(f'/tasks/{tid}',headers=hx).json();key=unwrap_dek(latest['wrapped_dek_b64'],kx,task_id=tid,my_user_id=x);nonce=os.urandom(12)
            ciphertext=AESGCM(key).encrypt(nonce,json.dumps({'title':'Edited','description':'new'}).encode(),_payload_aad(tid,1))
            update={'payload_ciphertext_b64':base64.b64encode(ciphertext).decode(),'nonce_b64':base64.b64encode(nonce).decode(),'deadline':'2026-12-31','revision':latest['revision']}
            self.assertEqual(c.put(f'/tasks/{tid}',headers=hy,json=update).status_code,404)
            self.assertEqual(c.put(f'/tasks/{tid}',headers=hx,json=update).status_code,200)
            self.assertEqual(c.put(f'/tasks/{tid}',headers=hx,json=update).status_code,409)
            self.assertEqual(decrypt_task_from_server(c.get('/sync',headers=hz).json()['tasks'][0],kz)['title'],'Edited')
            self.assertEqual(c.post(f'/tasks/{tid}/complete',headers=hz).json()['task_status'],'in_progress')
            self.assertEqual(c.get('/sync',headers=ht).json()['tasks'][0]['my_status'],'in_progress')
            self.assertEqual(c.post(f'/tasks/{tid}/complete',headers=ht).json()['task_status'],'completed')
            self.assertEqual(c.delete(f'/tasks/{tid}',headers=hy).status_code,404)
            self.assertEqual(c.delete(f'/tasks/{tid}',headers=hx).status_code,200)
            self.assertEqual(c.get('/sync',headers=hy).json()['tasks'],[])
            self.assertIn('TASK_DELETED',[l['action'] for l in c.get('/logs',headers=hx).json()])
    def test_key_replacement_and_minimum(self):
        with tempfile.TemporaryDirectory() as tmp, TestClient(make_app(Path(tmp)/'test.db','test-secret-which-is-at-least-32-bytes-long')) as c:
            pub=base64.b64encode(b'R'*294).decode()
            self.assertEqual(c.post('/auth/register',json={'name':'A','email':'a@e.com','password':'1','public_key_b64':pub}).status_code,422)
            _,pub,_=generate_mlkem_keypair()
            r=c.post('/auth/register',json={'name':'A','email':'a@e.com','password':'1','public_key_b64':pub});self.assertEqual(r.status_code,201)
            h={'Authorization':'Bearer '+r.json()['access_token']}
            _,new,_=generate_mlkem_keypair()
            self.assertEqual(c.put('/profile/public-key',headers=h,json={'public_key_b64':new}).status_code,409)
            self.assertEqual(c.put('/profile/public-key',headers=h,json={'public_key_b64':pub}).status_code,200)
