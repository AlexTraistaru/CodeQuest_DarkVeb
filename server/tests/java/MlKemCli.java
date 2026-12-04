package com.example.hacksie;
import java.util.Base64;
import java.util.Arrays;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.pqc.crypto.mlkem.*;

/** Test-only CLI for the exact envelope implementation used by the Android client. */
public class MlKemCli {
    static String b(byte[] data){return Base64.getEncoder().encodeToString(data);}
    static byte[] u(String data){return Base64.getDecoder().decode(data);}
    public static void main(String[] args)throws Exception{
        switch(args[0]){
            case "key": {
                MLKEMKeyPairGenerator g=new MLKEMKeyPairGenerator();g.init(new MLKEMKeyGenerationParameters(new java.security.SecureRandom(),args.length>1&&"1024".equals(args[1])?MLKEMParameters.ml_kem_1024:MLKEMParameters.ml_kem_768));AsymmetricCipherKeyPair pair=g.generateKeyPair();
                System.out.println(b(MlKemEnvelope.publicDer((MLKEMPublicKeyParameters)pair.getPublic())));System.out.println(b(((MLKEMPrivateKeyParameters)pair.getPrivate()).getEncoded()));break;
            }
            case "wrap":System.out.println(b(MlKemEnvelope.wrap(u(args[1]),u(args[2]),args[3],Integer.parseInt(args[4]),Integer.parseInt(args[5]))));break;
            case "unwrap":System.out.println(b(MlKemEnvelope.unwrap(u(args[1]),new MLKEMPrivateKeyParameters(MlKemEnvelope.parameters(u(args[2])),u(args[3])),args[4],Integer.parseInt(args[5]),Integer.parseInt(args[6]))));break;
            case "secret":{
                byte[] envelope=u(args[1]); MLKEMExtractor e=new MLKEMExtractor(new MLKEMPrivateKeyParameters(MlKemEnvelope.parameters(u(args[2])),u(args[3])));System.out.println(b(e.extractSecret(Arrays.copyOf(envelope,e.getEncapsulationLength()))));break;
            }
            default: throw new IllegalArgumentException("unknown test command");
        }
    }
}
