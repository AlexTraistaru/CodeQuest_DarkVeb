package com.example.hacksie;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.pqc.crypto.mlkem.*;

/** FIPS 203 ML-KEM + HKDF-SHA256 + AES-GCM; byte format matches server/e2ee_client.py. */
final class MlKemEnvelope {
    private static final SecureRandom RNG = new SecureRandom();
    private static final String OID768="2.16.840.1.101.3.4.4.2", OID1024="2.16.840.1.101.3.4.4.3";
    static byte[] utf(String s){return s.getBytes(StandardCharsets.UTF_8);}
    static byte[] join(byte[] a,byte[] b){byte[] out=Arrays.copyOf(a,a.length+b.length);System.arraycopy(b,0,out,a.length,b.length);return out;}
    static MLKEMParameters parameters(byte[] der)throws Exception{
        SubjectPublicKeyInfo info=SubjectPublicKeyInfo.getInstance(der);
        String oid=info.getAlgorithm().getAlgorithm().getId();
        int n=info.getPublicKeyData().getBytes().length;
        if(info.getAlgorithm().getParameters()!=null||info.getPublicKeyData().getPadBits()!=0)throw new GeneralSecurityException("Cheie ML-KEM DER invalidă");
        if(OID768.equals(oid)&&n==1184)return MLKEMParameters.ml_kem_768;
        if(OID1024.equals(oid)&&n==1568)return MLKEMParameters.ml_kem_1024;
        throw new GeneralSecurityException("Algoritm ML-KEM nesuportat");
    }
    static byte[] publicDer(MLKEMPublicKeyParameters key)throws Exception{
        String oid=key.getParameters()==MLKEMParameters.ml_kem_768?OID768:OID1024;
        return new SubjectPublicKeyInfo(new AlgorithmIdentifier(new ASN1ObjectIdentifier(oid)),key.getEncoded()).getEncoded("DER");
    }
    static AsymmetricCipherKeyPair generate(){MLKEMKeyPairGenerator g=new MLKEMKeyPairGenerator();g.init(new MLKEMKeyGenerationParameters(RNG,MLKEMParameters.ml_kem_768));return g.generateKeyPair();}
    static byte[] kek(byte[] secret,String id,int user,int version){HKDFBytesGenerator hkdf=new HKDFBytesGenerator(new SHA256Digest());hkdf.init(new HKDFParameters(secret,null,utf("dek-wrap:"+id+":"+user+":v"+version)));byte[] out=new byte[32];hkdf.generateBytes(out,0,32);return out;}
    static byte[] aes(int mode,byte[] key,byte[] nonce,byte[] aad,byte[] input)throws Exception{Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(mode,new SecretKeySpec(key,"AES"),new GCMParameterSpec(128,nonce));c.updateAAD(aad);return c.doFinal(input);}
    static byte[] wrap(byte[] dek,byte[] der,String id,int user,int version)throws Exception{
        if(dek.length!=32)throw new GeneralSecurityException("DEK invalid");
        MLKEMPublicKeyParameters pub=new MLKEMPublicKeyParameters(parameters(der),SubjectPublicKeyInfo.getInstance(der).getPublicKeyData().getBytes());
        SecretWithEncapsulation enc=new MLKEMGenerator(RNG).generateEncapsulated(pub);byte[] secret=null,key=null;
        try{secret=enc.getSecret();byte[] ct=enc.getEncapsulation(),nonce=new byte[12];RNG.nextBytes(nonce);key=kek(secret,id,user,version);return join(join(ct,nonce),aes(Cipher.ENCRYPT_MODE,key,nonce,join(utf(id+":"+user+":v"+version),ct),dek));}
        finally{if(secret!=null)Arrays.fill(secret,(byte)0);if(key!=null)Arrays.fill(key,(byte)0);enc.destroy();}
    }
    static byte[] unwrap(byte[] envelope,MLKEMPrivateKeyParameters priv,String id,int user,int version)throws Exception{
        MLKEMExtractor extractor=new MLKEMExtractor(priv);int n=extractor.getEncapsulationLength();if(envelope.length!=n+60)throw new GeneralSecurityException("Plic ML-KEM invalid");
        byte[] ct=Arrays.copyOfRange(envelope,0,n),nonce=Arrays.copyOfRange(envelope,n,n+12),secret=extractor.extractSecret(ct),key=null;
        try{key=kek(secret,id,user,version);byte[] dek=aes(Cipher.DECRYPT_MODE,key,nonce,join(utf(id+":"+user+":v"+version),ct),Arrays.copyOfRange(envelope,n+12,envelope.length));if(dek.length!=32)throw new GeneralSecurityException("DEK invalid");return dek;}
        finally{Arrays.fill(secret,(byte)0);if(key!=null)Arrays.fill(key,(byte)0);}
    }
}
