package common;

import java.nio.file.Files;
import java.nio.file.Path;

public final class IntegrityUtils {
    
    private IntegrityUtils() {
    }

    public static Path getHashFilePath(Path filePath) {
        return Path.of(filePath.toString() + ".hash");
    }

    public static String computeFileHashBase64(Path filePath) throws Exception {
        byte[] fileBytes = Files.readAllBytes(filePath);
        return HashUtils.sha256Base64(fileBytes);
    }

    public static String computeBytesHashBase64(byte[] data) throws Exception {
        return HashUtils.sha256Base64(data);
    }

    public static void writeHashFile(Path filePath) throws Exception {
        if (!Files.exists(filePath)) {
            return;
        }

        String hashBase64 = computeFileHashBase64(filePath);
        Path hashFile = getHashFilePath(filePath);

        Files.writeString(hashFile, hashBase64);
    }

    public static void writeHashFileForBytes(Path filePath, byte[] plaintextBytes) throws Exception {
        Path hashFile = getHashFilePath(filePath);
        String hashBase64 = computeBytesHashBase64(plaintextBytes);
        Files.writeString(hashFile, hashBase64);
    }

    public static boolean verifyIntegrity(Path filePath) throws Exception {
        if (!Files.exists(filePath)) {
            return true;
        }


        Path hashFile = getHashFilePath(filePath);
        if (!Files.exists(hashFile)) {
            return false;
        }

        String expectedHash = Files.readString(hashFile).trim();
        String actualHash = computeFileHashBase64(filePath);

        return expectedHash.equals(actualHash);
    }

    public static boolean verifyIntegrityForBytes(Path filePath, byte[] plaintextBytes) throws Exception {
        if (!Files.exists(filePath)) {
            return true;
        }

        Path hashFile = getHashFilePath(filePath);
        if (!Files.exists(hashFile)) {
            return false;
        }

        String expectedHash = Files.readString(hashFile).trim();
        String actualHash = computeBytesHashBase64(plaintextBytes);

        return expectedHash.equals(actualHash);
    }

    public static void verifyIntegrityOrFail(Path filePath) throws Exception {
        if (!verifyIntegrity(filePath)) {
            System.out.println("NOK-INTEGRITY");
            throw new IllegalStateException("Falha de integridade em: " + filePath);
        }
    }

    public static void verifyIntegrityOrFail(Path filePath, byte[] plaintextBytes) throws Exception {
        if (!verifyIntegrityForBytes(filePath, plaintextBytes)) {
            System.out.println("NOK-INTEGRITY");
            throw new IllegalStateException("Falha de integridade em: " + filePath);
        }
    }
}
