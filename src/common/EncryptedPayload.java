package common;

import java.util.Base64;

public class EncryptedPayload {

    private final byte[] iv;
    private final byte[] ciphertext;

    public EncryptedPayload(byte[] iv, byte[] ciphertext) {
        this.iv = iv;
        this.ciphertext = ciphertext;
    }

    public byte[] getIv() {
        return iv;
    }

    public byte[] getCiphertext() {
        return ciphertext;
    }

    public String toStorageString() {
        return Base64.getEncoder().encodeToString(iv)
                + ";"
                + Base64.getEncoder().encodeToString(ciphertext);
    }

    public static EncryptedPayload fromStorageString(String value) {
        String[] parts = value.split(";");

        if (parts.length != 2) {
            throw new IllegalArgumentException("Formato inválido de EncryptedPayload");
        }

        byte[] iv = Base64.getDecoder().decode(parts[0]);
        byte[] ciphertext = Base64.getDecoder().decode(parts[1]);

        return new EncryptedPayload(iv, ciphertext);
    }
}