package storage;

import common.Constants;

import java.nio.file.Files;
import java.nio.file.Path;

public class SectionKeyRepository {

    private final Path keysDirectory;

    public SectionKeyRepository() throws Exception {
        this.keysDirectory = Path.of(Constants.DATA_DIR, "keys");
        Files.createDirectories(keysDirectory);
    }

    private Path buildPath(String houseName, String section, String userId) {
        return keysDirectory.resolve(
                "key." + houseName + "." + section + "." + userId
        );
    }

    public synchronized void saveEncryptedSectionKey(
            String houseName,
            String section,
            String userId,
            byte[] encryptedKey
    ) throws Exception {

        Path path = buildPath(houseName, section, userId);
        Files.write(path, encryptedKey);
    }

    public synchronized byte[] loadEncryptedSectionKey(
            String houseName,
            String section,
            String userId
    ) throws Exception {

        Path path = buildPath(houseName, section, userId);

        if (!Files.exists(path)) {
            return null;
        }

        return Files.readAllBytes(path);
    }

    public synchronized boolean exists(
            String houseName,
            String section,
            String userId
    ) {
        return Files.exists(buildPath(houseName, section, userId));
    }
}