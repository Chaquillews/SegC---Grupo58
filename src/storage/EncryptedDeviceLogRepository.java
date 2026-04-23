package storage;

import common.Constants;
import common.EncryptedPayload;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;

public class EncryptedDeviceLogRepository {

    public static class EncryptedLogEntry {
        private final String timestamp;
        private final EncryptedPayload payload;

        public EncryptedLogEntry(String timestamp, EncryptedPayload payload) {
            this.timestamp = timestamp;
            this.payload = payload;
        }

        public String getTimestamp() {
            return timestamp;
        }

        public EncryptedPayload getPayload() {
            return payload;
        }
    }

    public synchronized void appendEncryptedLog(
            String houseName,
            String deviceId,
            String timestamp,
            EncryptedPayload payload
    ) throws Exception {

        Path logPath = Path.of(
                Constants.LOGS_DIR,
                houseName + "_" + deviceId + ".elog"
        );

        String line = timestamp + ";" + payload.toStorageString()
                + System.lineSeparator();

        Files.writeString(
                logPath,
                line,
                StandardOpenOption.CREATE,
                StandardOpenOption.APPEND
        );
    }

    public synchronized List<EncryptedLogEntry> readEncryptedLog(
            String houseName,
            String deviceId
    ) throws Exception {

        Path logPath = Path.of(
                Constants.LOGS_DIR,
                houseName + "_" + deviceId + ".elog"
        );

        List<EncryptedLogEntry> result = new ArrayList<>();

        if (!Files.exists(logPath)) {
            return result;
        }

        List<String> lines = Files.readAllLines(logPath);

        for (String line : lines) {
            String[] parts = line.split(";", 3);

            if (parts.length != 3) {
                continue;
            }

            String timestamp = parts[0];
            EncryptedPayload payload =
                    EncryptedPayload.fromStorageString(parts[1] + ";" + parts[2]);

            result.add(new EncryptedLogEntry(timestamp, payload));
        }

        return result;
    }
}