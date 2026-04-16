package storage;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

import common.Constants;
import common.HashUtils;
import common.IntegrityUtils;

import java.util.List;

public class UserRepository {

    private final Path usersFilePath;

    public UserRepository() {
        this.usersFilePath = Path.of(Constants.USERS_FILE);
    }

    public synchronized boolean userExists(String userId) throws Exception {
        if (!Files.exists(usersFilePath)) {
            return false;
        }

        IntegrityUtils.verifyIntegrityOrFail(usersFilePath);

        List<String> lines = Files.readAllLines(usersFilePath);
        for (String line : lines) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) {
                continue;
            }

            String[] parts = trimmed.split(":");
            if (parts.length != 3) {
                continue;
            }

            if (parts[0].trim().equals(userId)) {
                return true;
            }
        }

        return false;
    }

    public synchronized boolean validateUserPassword(String userId, String password) throws Exception {
        if (!Files.exists(usersFilePath)) {
            return false;
        }

        IntegrityUtils.verifyIntegrityOrFail(usersFilePath);

        List<String> lines = Files.readAllLines(usersFilePath);
        for (String line : lines) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) {
                continue;
            }

            String[] parts = trimmed.split(":");
            if (parts.length != 3) {
                continue;
            }

            String storedUserId = parts[0].trim();
            String storedHash = parts[1].trim();
            String storedSalt = parts[2].trim();

            if (!storedUserId.equals(userId)) {
                continue;
            }

            String computedHash = HashUtils.hashPasswordWithSalt(password, storedSalt);
            return storedHash.equals(computedHash);
        }

        return false;
    }

    public synchronized void createUser(String userId, String password) throws Exception {
        String salt = HashUtils.generateSaltBase64();
        String hash = HashUtils.hashPasswordWithSalt(password, salt);

        try (BufferedWriter writer = Files.newBufferedWriter(
                usersFilePath,
                StandardOpenOption.CREATE,
                StandardOpenOption.APPEND)) {
            writer.write(userId + ":" + hash + ":" + salt);
            writer.newLine();
        }

        IntegrityUtils.writeHashFile(usersFilePath);
    }
}
