package service;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;

import common.Constants;
import common.HashUtils;
import common.IntegrityUtils;
import common.PbeFileCrypto;
import common.ResponseCode;

public class AttestationService {
    private final Path attestationFilePath;
    private final SecureRandom secureRandom;
    private final PbeFileCrypto fileCrypto;

    public AttestationService(PbeFileCrypto fileCrypto) {
        this.attestationFilePath = Path.of(Constants.ATTESTATION_FILE);
        this.secureRandom = new SecureRandom();
        this.fileCrypto = fileCrypto;
    }

    public synchronized long generateNonce() {
        return secureRandom.nextLong();
    }

    public synchronized ResponseCode attestClient(long nonce, String receivedHashBase64) throws Exception {
        if (!Files.exists(attestationFilePath)) {
            return ResponseCode.ATTESTATION_FAILED;
        }

        byte[] encryptedBytes = Files.readAllBytes(attestationFilePath);
        byte[] plaintextBytes = fileCrypto.decrypt(encryptedBytes);

        IntegrityUtils.verifyIntegrityOrFail(attestationFilePath, plaintextBytes);

        String referenceJarPath = new String(plaintextBytes, StandardCharsets.UTF_8).trim();
        if (referenceJarPath.isEmpty()) {
            return ResponseCode.ATTESTATION_FAILED;
        }

        Path referenceJar = Path.of(referenceJarPath);
        if (!Files.exists(referenceJar)) {
            return ResponseCode.ATTESTATION_FAILED;
        }

        byte[] nonceBytes = HashUtils.longToBytes(nonce);
        byte[] jarBytes = Files.readAllBytes(referenceJar);
        byte[] payload = HashUtils.concat(nonceBytes, jarBytes);

        String expectedHash = HashUtils.sha256Base64(payload);

        if (expectedHash.equals(receivedHashBase64)) {
            return ResponseCode.ATTESTATION_OK;
        }

        return ResponseCode.ATTESTATION_FAILED;
    }

    public synchronized void initializeReferenceJarPath(String referenceJarPath) throws Exception {
        byte[] plaintextBytes = referenceJarPath.getBytes(StandardCharsets.UTF_8);
        byte[] encryptedBytes = fileCrypto.encrypt(plaintextBytes);

        Files.write(attestationFilePath, encryptedBytes);
        IntegrityUtils.writeHashFileForBytes(attestationFilePath, plaintextBytes);
    }
}
