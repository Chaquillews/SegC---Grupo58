package common;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import java.security.SecureRandom;

public class SymmetricCryptoUtil {

    private static final String AES_TRANSFORMATION = "AES/CBC/PKCS5Padding";

    public static SecretKey generateAesKey() throws Exception {
        KeyGenerator keyGenerator = KeyGenerator.getInstance("AES");
        keyGenerator.init(128);
        return keyGenerator.generateKey();
    }

    public static EncryptedPayload encrypt(byte[] plaintext, SecretKey key) throws Exception {
        Cipher cipher = Cipher.getInstance(AES_TRANSFORMATION);

        byte[] iv = new byte[16];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);

        cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));

        byte[] ciphertext = cipher.doFinal(plaintext);

        return new EncryptedPayload(iv, ciphertext);
    }

    public static byte[] decrypt(EncryptedPayload payload, SecretKey key) throws Exception {
        Cipher cipher = Cipher.getInstance(AES_TRANSFORMATION);

        cipher.init(
                Cipher.DECRYPT_MODE,
                key,
                new IvParameterSpec(payload.getIv())
        );

        return cipher.doFinal(payload.getCiphertext());
    }
}