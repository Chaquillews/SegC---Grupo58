package storage;

import common.Constants;
import common.EncryptedPayload;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class EncryptedDeviceStateRepository {

    public static class EncryptedDeviceState {
        private final String houseName;
        private final String deviceId;
        private final String section;
        private final String timestamp;
        private final EncryptedPayload payload;

        public EncryptedDeviceState(
                String houseName,
                String deviceId,
                String section,
                String timestamp,
                EncryptedPayload payload
        ) {
            this.houseName = houseName;
            this.deviceId = deviceId;
            this.section = section;
            this.timestamp = timestamp;
            this.payload = payload;
        }

        public String getHouseName() {
            return houseName;
        }

        public String getDeviceId() {
            return deviceId;
        }

        public String getSection() {
            return section;
        }

        public String getTimestamp() {
            return timestamp;
        }

        public EncryptedPayload getPayload() {
            return payload;
        }
    }

    private final Path filePath;

    public EncryptedDeviceStateRepository() throws Exception {
        this.filePath = Path.of(Constants.DATA_DIR, "device_state_secure.txt");

        if (!Files.exists(filePath)) {
            Files.createFile(filePath);
        }
    }

    public synchronized void saveOrUpdateEncryptedState(
            String houseName,
            String deviceId,
            String section,
            String timestamp,
            EncryptedPayload payload
    ) throws Exception {

        Map<String, EncryptedDeviceState> states = loadAllEncryptedStates();

        String key = houseName + ":" + deviceId;

        states.put(
                key,
                new EncryptedDeviceState(
                        houseName,
                        deviceId,
                        section,
                        timestamp,
                        payload
                )
        );

        StringBuilder content = new StringBuilder();

        for (EncryptedDeviceState state : states.values()) {
            content.append(state.getHouseName()).append(";")
                    .append(state.getDeviceId()).append(";")
                    .append(state.getSection()).append(";")
                    .append(state.getTimestamp()).append(";")
                    .append(state.getPayload().toStorageString())
                    .append(System.lineSeparator());
        }

        Files.writeString(filePath, content.toString());
    }

    public synchronized Map<String, EncryptedDeviceState> loadAllEncryptedStates() throws Exception {
        Map<String, EncryptedDeviceState> result = new HashMap<>();

        List<String> lines = Files.readAllLines(filePath);

        for (String line : lines) {
            String trimmed = line.trim();

            if (trimmed.isEmpty()) {
                continue;
            }

            String[] parts = trimmed.split(";", 6);

            if (parts.length != 6) {
                continue;
            }

            String houseName = parts[0];
            String deviceId = parts[1];
            String section = parts[2];
            String timestamp = parts[3];

            EncryptedPayload payload =
                    EncryptedPayload.fromStorageString(parts[4] + ";" + parts[5]);

            result.put(
                    houseName + ":" + deviceId,
                    new EncryptedDeviceState(
                            houseName,
                            deviceId,
                            section,
                            timestamp,
                            payload
                    )
            );
        }

        return result;
    }
}