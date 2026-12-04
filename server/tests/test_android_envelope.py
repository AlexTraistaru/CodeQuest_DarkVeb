"""Exercise the Java crypto used by Android without requiring the Android SDK.
Set CODEQUEST_BCPROV_JAR to a bcprov-jdk18on 1.80 jar and install a JDK.
This does not test Android Keystore, UI, Gradle or native Python ML-KEM.
"""
import base64, json, os, shutil, subprocess, tempfile, unittest, uuid
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient
from main import make_app
from e2ee_client import unpack_mlkem_envelope_with_secret, pack_mlkem_envelope_from_secret, split_mlkem_envelope

JAR=os.environ.get('CODEQUEST_BCPROV_JAR','')
ROOT=Path(__file__).resolve().parents[2]
def b64(b):return base64.b64encode(b).decode()
def raw(s):return base64.b64decode(s)

@unittest.skipUnless(JAR and Path(JAR).is_file() and shutil.which('javac') and shutil.which('java'),'Set CODEQUEST_BCPROV_JAR and install JDK')
class AndroidEnvelopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.addClassCleanup(cls.tmp.cleanup)
        subprocess.run(['javac','-cp',JAR,'-d',cls.tmp.name,str(ROOT/'app/src/main/java/com/example/hacksie/MlKemEnvelope.java'),str(ROOT/'server/tests/java/MlKemCli.java')],check=True,capture_output=True,text=True)
    def cli(self,*args):
        r=subprocess.run(['java','-cp',JAR+os.pathsep+self.tmp.name,'com.example.hacksie.MlKemCli',*map(str,args)],check=True,capture_output=True,text=True)
        return r.stdout.strip().splitlines()
    def test_java_python_envelope(self):
        for alg,expected in [('768',1148),('1024',1628)]:
            with self.subTest(alg=alg):
                pub,priv=self.cli('key',alg);dek=os.urandom(32);tid=str(uuid.uuid4());wrapped=self.cli('wrap',b64(dek),pub,tid,4,1)[0]
                self.assertEqual(len(raw(wrapped)),expected)
                self.assertEqual(raw(self.cli('unwrap',wrapped,pub,priv,tid,4,1)[0]),dek)
                shared=raw(self.cli('secret',wrapped,pub,priv)[0]);self.assertEqual(unpack_mlkem_envelope_with_secret(wrapped,shared,task_id=tid,my_user_id=4),dek)
                ct,_,_=split_mlkem_envelope(wrapped);repacked=pack_mlkem_envelope_from_secret(dek,shared,ct,task_id=tid,recipient_id=4)
                self.assertEqual(raw(self.cli('unwrap',repacked,pub,priv,tid,4,1)[0]),dek)
                with self.assertRaises(subprocess.CalledProcessError): self.cli('unwrap',wrapped,pub,priv,tid,5,1)
    def test_full_api_with_java_keys(self):
        with tempfile.TemporaryDirectory() as tmp, TestClient(make_app(Path(tmp)/'test.db','test-secret-which-is-at-least-32-bytes-long')) as c:
            def user(name):
                pub,priv=self.cli('key');r=c.post('/auth/register',json={'name':name,'email':name+'@e.com','password':'a','public_key_b64':pub});self.assertEqual(r.status_code,201,r.text);j=r.json();return j['user']['id'],{'Authorization':'Bearer '+j['access_token']},pub,priv
            x,hx,px,kx=user('Alex');y,hy,py,ky=user('Ana');z,hz,pz,kz=user('Dragos');t,ht,pt,kt=user('Maria')
            self.assertEqual({u['id'] for u in c.get('/users',headers=hx).json()},{y,z,t})
            self.assertEqual(c.put('/profile/public-key',headers=hx,json={'public_key_b64':py}).status_code,409)
            self.assertEqual(c.put('/profile/public-key',headers=hx,json={'public_key_b64':px}).status_code,200)
            gid=c.post('/groups',headers=hy,json={'name':'IT Team'}).json()['id'];self.assertEqual(c.post(f'/groups/{gid}/members',headers=hy,json={'user_id':z}).status_code,200)
            tid=str(uuid.uuid4());key=os.urandom(32);nonce=os.urandom(12)
            def payload(title,nonce):return b64(AESGCM(key).encrypt(nonce,json.dumps({'title':title,'description':'secret'}).encode(),f'{tid}:v1'.encode()))
            body={'id':tid,'payload_ciphertext_b64':payload('Task',nonce),'nonce_b64':b64(nonce),'deadline':'2026-12-30','key_version':1,'creator_wrapped_dek_b64':self.cli('wrap',b64(key),px,tid,x,1)[0],'initial_assignees':[{'user_id':y,'wrapped_dek_b64':self.cli('wrap',b64(key),py,tid,y,1)[0],'group_id':gid}]}
            r=c.post('/tasks',headers=hx,json=body);self.assertEqual(r.status_code,201,r.text)
            nt=c.get('/notifications',headers=hy).json()[0];self.assertEqual(nt['actor_name'],'Alex')
            self.assertEqual(c.get('/sync',headers=hy).json()['notifications'][0]['actor_name'],'Alex')
            self.assertEqual(c.patch('/profile',headers=hx,json={'name':'Alex Updated'}).status_code,200)
            self.assertEqual(c.get('/notifications',headers=hy).json()[0]['actor_name'],'Alex')
            task=c.get('/sync',headers=hy).json()['tasks'][0];self.assertEqual(task['participants'][1]['target_group_id'],gid)
            self.assertEqual(raw(self.cli('unwrap',task['wrapped_dek_b64'],py,ky,tid,y,1)[0]),key)
            self.assertEqual(c.post('/profile/delete',headers=hy,json={'password':'a'}).status_code,409)
            for uid,pub in [(z,pz),(t,pt)]:
                rr=c.post(f'/tasks/{tid}/delegate',headers=hy,json={'recipient_id':uid,'wrapped_dek_b64':self.cli('wrap',b64(key),pub,tid,uid,1)[0]});self.assertEqual(rr.status_code,201,rr.text)
            latest=c.get(f'/tasks/{tid}',headers=hx).json();nonce2=os.urandom(12);edit={'payload_ciphertext_b64':payload('Edited',nonce2),'nonce_b64':b64(nonce2),'deadline':'2026-12-31','revision':latest['revision']}
            self.assertEqual(c.put(f'/tasks/{tid}',headers=hy,json=edit).status_code,404);self.assertEqual(c.put(f'/tasks/{tid}',headers=hx,json=edit).status_code,200)
            ztask=c.get('/sync',headers=hz).json()['tasks'][0];zk=raw(self.cli('unwrap',ztask['wrapped_dek_b64'],pz,kz,tid,z,1)[0]);self.assertEqual(json.loads(AESGCM(zk).decrypt(raw(ztask['nonce_b64']),raw(ztask['payload_ciphertext_b64']),f'{tid}:v1'.encode()))['title'],'Edited')
            self.assertEqual(c.delete(f'/groups/{gid}',headers=hy).status_code,200)
            self.assertEqual(c.post(f'/tasks/{tid}/complete',headers=hz).json()['task_status'],'in_progress');self.assertEqual(c.get('/sync',headers=ht).json()['tasks'][0]['my_status'],'in_progress')
            self.assertEqual(c.post(f'/tasks/{tid}/complete',headers=ht).json()['task_status'],'completed')
            self.assertEqual(c.post('/profile/delete',headers=hy,json={'password':'a'}).status_code,200)
            self.assertTrue(any(l['actor_name']=='Ana' and l['action']=='GROUP_CREATED' for l in c.get('/logs',headers=hx).json()))
            self.assertEqual(c.delete(f'/tasks/{tid}',headers=hx).status_code,200)
            self.assertEqual(c.get('/sync',headers=hz).json()['tasks'],[])
