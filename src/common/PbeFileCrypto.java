package common;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public class PbeFileCrypto {
    private static final int SALT_LENGTH = 16;
    private static final int IV_LENGTH = 16;
    private static final int ITERATIONS = 65536;
    private static final int KEY_LENGTH = 128;

    private final String password;
    private final Path salFilePath;

    public PbeFileCrypto(String password, Path saltFilePath) {
        this.password = password;
        this.salFilePath = saltFilePath;
    }

    private byte[] getOrCreateSalt() throws Exception {
        if (Files.exists(salFilePath)) {
            return Files.readAllBytes(salFilePath);
        }

        byte[] salt = new byte[SALT_LENGTH];
        new SecureRandom().nextBytes(salt);
        Files.write(salFilePath, salt);
        return salt;
    }

    private SecretKey deriveKey() throws Exception {
        byte[] salt = getOrCreateSalt();

        PBEKeySpec spec = new PBEKeySpec(
            password.toCharArray(),
            salt,
            ITERATIONS,
            KEY_LENGTH
        );

        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] keyBytes = factory.generateSecret(spec).getEncoded();

        return new SecretKeySpec(keyBytes, "AES");
    }

    public byte[] encrypt(byte[] plaintext) throws Exception {
        SecretKey key = deriveKey();

        byte[] iv = new byte[IV_LENGTH];
        new SecureRandom().nextBytes(iv);

        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));

        byte[] ciphertext = cipher.doFinal(plaintext);

        byte[] result = new byte[IV_LENGTH + ciphertext.length];
        System.arraycopy(iv, 0, result, 0, IV_LENGTH);
        System.arraycopy(ciphertext, 0, result, IV_LENGTH, ciphertext.length);

        return result;
    }

    public byte[] decrypt(byte[] encryptedData) throws Exception {
        if (encryptedData.length < IV_LENGTH) {
            System.out.println("NOK-INTEGRITY");
            throw new IllegalStateException("Dados cifrados inválidos.");
        }

        try {
            SecretKey key = deriveKey();

            byte[] iv = Arrays.copyOfRange(encryptedData, 0, IV_LENGTH);
            byte[] ciphertext = Arrays.copyOfRange(encryptedData, IV_LENGTH, encryptedData.length);

            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(iv));

            return cipher.doFinal(ciphertext);

        } catch (Exception e) {
            System.out.println("NOK-INTEGRITY");
            throw new IllegalStateException("Falha ao decifrar ficheiro protegido.", e);
        }
    }

}
