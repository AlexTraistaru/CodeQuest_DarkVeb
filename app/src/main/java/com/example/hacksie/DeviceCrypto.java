package com.example.hacksie;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.json.JSONObject;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.pqc.crypto.mlkem.*;

final class DeviceCrypto {
    private static final SecureRandom RNG=new SecureRandom();
    static byte[] random(int n){byte[] b=new byte[n];RNG.nextBytes(b);return b;}
    static String b64(byte[] b){return Base64.encodeToString(b,Base64.NO_WRAP);}
    static byte[] unb64(String s){return Base64.decode(s,Base64.DEFAULT);}
    static byte[] utf(String s){return s.getBytes(StandardCharsets.UTF_8);}
    static String fingerprint(byte[] b)throws Exception{StringBuilder out=new StringBuilder();for(byte x:MessageDigest.getInstance("SHA-256").digest(b))out.append(String.format(java.util.Locale.ROOT,"%02x",x&255));return out.toString();}
    static String scope(String base,int uid)throws Exception{return fingerprint(utf(base+"#"+uid));}
    static KeyStore ks()throws Exception{KeyStore k=KeyStore.getInstance("AndroidKeyStore");k.load(null);return k;}
    static synchronized SecretKey storageKey()throws Exception{
        String alias="codequest-storage-v3";KeyStore k=ks();if(!k.containsAlias(alias)){
            KeyGenerator g=KeyGenerator.getInstance("AES","AndroidKeyStore");g.init(new KeyGenParameterSpec.Builder(alias,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT).setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).build());g.generateKey();}
        return (SecretKey)ks().getKey(alias,null);
    }
    static String seal(String text,String aad)throws Exception{Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.ENCRYPT_MODE,storageKey());c.updateAAD(utf(aad));return b64(c.getIV())+":"+b64(c.doFinal(utf(text)));}
    static String unseal(String blob,String aad)throws Exception{String[] a=blob.split(":",2);Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.DECRYPT_MODE,storageKey(),new GCMParameterSpec(128,unb64(a[0])));c.updateAAD(utf(aad));return new String(c.doFinal(unb64(a[1])),StandardCharsets.UTF_8);}
    // Keep old RSA storage untouched; new ML-KEM keys have a separate protected namespace.
    static final class Keys {
        final byte[] publicDer; final MLKEMPrivateKeyParameters privateKey;
        Keys(byte[] p,MLKEMPrivateKeyParameters k){publicDer=p;privateKey=k;}
    }
    static synchronized Keys keys(String scope,boolean create)throws Exception{
        android.content.SharedPreferences prefs=ApiClient.context().getSharedPreferences("device_keys_mlkem_v1",0);
        String saved=prefs.getString(scope,null);
        if(saved!=null){JSONObject j=new JSONObject(unseal(saved,"mlkem:"+scope));byte[] pub=unb64(j.getString("public"));byte[] priv=unb64(j.getString("private"));try{return new Keys(pub,new MLKEMPrivateKeyParameters(MlKemEnvelope.parameters(pub),priv));}finally{Arrays.fill(priv,(byte)0);}}
        if(!create)throw new GeneralSecurityException("Cheia privată ML-KEM lipsește. Folosește dispozitivul pe care ai înregistrat cheia.");
        AsymmetricCipherKeyPair pair=MlKemEnvelope.generate();byte[] pub=MlKemEnvelope.publicDer((MLKEMPublicKeyParameters)pair.getPublic());MLKEMPrivateKeyParameters priv=(MLKEMPrivateKeyParameters)pair.getPrivate();byte[] raw=priv.getEncoded();
        try{JSONObject j=new JSONObject().put("public",b64(pub)).put("private",b64(raw));if(!prefs.edit().putString(scope,seal(j.toString(),"mlkem:"+scope)).commit())throw new java.io.IOException("Cheia nu a putut fi salvată");return new Keys(pub,priv);}finally{Arrays.fill(raw,(byte)0);}
    }
    static String wrap(byte[] dek,String pub,String taskId,int userId,int version)throws Exception{return b64(MlKemEnvelope.wrap(dek,unb64(pub),taskId,userId,version));}
    static byte[] unwrap(JSONObject task)throws Exception{return MlKemEnvelope.unwrap(unb64(task.getString("wrapped_dek_b64")),keys(ApiClient.scope(),false).privateKey,task.getString("id"),ApiClient.userId(),task.getInt("key_version"));}
    static JSONObject encrypt(String id,int version,String title,String desc,byte[] dek)throws Exception{byte[] nonce=random(12);Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.ENCRYPT_MODE,new SecretKeySpec(dek,"AES"),new GCMParameterSpec(128,nonce));c.updateAAD(utf(id+":v"+version));byte[] payload=utf(new JSONObject().put("title",title).put("description",desc).toString());return new JSONObject().put("payload_ciphertext_b64",b64(c.doFinal(payload))).put("nonce_b64",b64(nonce));}
    static JSONObject decrypt(JSONObject task)throws Exception{byte[] dek=unwrap(task);try{Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.DECRYPT_MODE,new SecretKeySpec(dek,"AES"),new GCMParameterSpec(128,unb64(task.getString("nonce_b64"))));c.updateAAD(utf(task.getString("id")+":v"+task.getInt("key_version")));return new JSONObject(new String(c.doFinal(unb64(task.getString("payload_ciphertext_b64"))),StandardCharsets.UTF_8));}finally{Arrays.fill(dek,(byte)0);}}
}
