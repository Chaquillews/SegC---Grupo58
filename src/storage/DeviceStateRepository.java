package storage;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import common.Constants;
import common.IntegrityUtils;
import model.Device;

public class DeviceStateRepository {
    private final Path deviceStateFilePath;

    public DeviceStateRepository() {
        this.deviceStateFilePath = Path.of(Constants.DEVICE_STATE_FILE);
    }

    public synchronized Map<String, Device> loadDeviceStates() throws Exception {
        Map<String, Device> deviceStates = new HashMap<>();
        if (!Files.exists(deviceStateFilePath)) {
            Files.createFile(deviceStateFilePath);
            IntegrityUtils.verifyIntegrityOrFail(deviceStateFilePath);
            return deviceStates;
        }

        List<String> lines = Files.readAllLines(deviceStateFilePath);
        for (String line : lines) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) {
                continue;
            }

            String[] parts = trimmed.split(";");
            if (parts.length != 4) {
                continue;
            }

            String houseName = parts[0].trim();
            String deviceId = parts[1].trim();

            int lastValue;
            try {
                lastValue = Integer.parseInt(parts[2].trim());
            } catch (NumberFormatException e) {
                continue;
            }

            String lastTimestamp = parts[3].trim();

            Device device = new Device(houseName, deviceId, deviceId.substring(0, 1));
            device.setLastValue(lastValue);
            device.setLastTimestamp(lastTimestamp);

            deviceStates.put(houseName + ":" + deviceId, device);
        }

        return deviceStates;
    }

    public synchronized void saveAllDeviceStates(Map<String, Device> deviceStates) throws Exception {
        StringBuilder content = new StringBuilder();

        for (Device device : deviceStates.values()) {
            if (device.getLastValue() == -1 || device.getLastTimestamp().isEmpty()) {
                continue;
            }

            content.append(device.getHouseName())
                    .append(";")
                    .append(device.getDeviceId())
                    .append(";")
                    .append(device.getLastValue())
                    .append(";")
                    .append(device.getLastTimestamp())
                    .append(System.lineSeparator());
        }

        Files.writeString(deviceStateFilePath, content.toString());
        IntegrityUtils.writeHashFile(deviceStateFilePath);
    }

    public synchronized void updateDeviceState(Device device) throws Exception {
        Map<String, Device> deviceStates = loadDeviceStates();
        String key = device.getHouseName() + ":" + device.getDeviceId();
        deviceStates.put(key, device);
        saveAllDeviceStates(deviceStates);
    }
}
