package com.example.hacksie;
import java.security.*;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import android.util.Base64;
final class Passwords {
    static String salt(){byte[] b=new byte[16];new SecureRandom().nextBytes(b);return Base64.encodeToString(b,Base64.NO_WRAP);}
    static String hash(String pass,String salt) {
        PBEKeySpec spec=new PBEKeySpec(pass.toCharArray(),Base64.decode(salt,Base64.NO_WRAP),210000,256);
        try {return Base64.encodeToString(SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded(),Base64.NO_WRAP);}
        catch(GeneralSecurityException e){throw new IllegalStateException(e);}finally{spec.clearPassword();}
    }
    static boolean verify(String pass,Account a){return MessageDigest.isEqual(Base64.decode(hash(pass,a.salt),Base64.NO_WRAP),Base64.decode(a.passwordHash,Base64.NO_WRAP));}
}
