package storage;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import model.Permission;
import common.Constants;
import common.IntegrityUtils;
import common.PbeFileCrypto;
import model.Device;
import model.House;

public class HouseRepository {
    private final Path housesFilePath;
    private final DeviceStateRepository deviceStateRepository;
    private final PbeFileCrypto fileCrypto;

    public HouseRepository(PbeFileCrypto fileCrypto) {
        this.housesFilePath = Path.of(Constants.HOUSES_FILE);
        this.deviceStateRepository = new DeviceStateRepository();
        this.fileCrypto = fileCrypto;
    }

    public synchronized Map<String, House> loadHouses() throws Exception {
        Map<String, House> houses = new HashMap<>();

        if (!Files.exists(housesFilePath)) {
            writeEncryptedContent("");
            return houses;
        }

        byte[] encryptedBytes = Files.readAllBytes(housesFilePath);

        if (encryptedBytes.length == 0) {
            writeEncryptedContent("");
            return houses;
        }

        byte[] plaintextBytes = fileCrypto.decrypt(encryptedBytes);

        IntegrityUtils.verifyIntegrityOrFail(housesFilePath, plaintextBytes);

        String content = new String(plaintextBytes, StandardCharsets.UTF_8);
        List<String> lines = content.lines().toList();

        for (String line : lines) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) {
                continue;
            }

            String[] parts = trimmed.split(";");
            if (parts.length < 3) {
                continue;
            }

            String type = parts[0].trim();

            if ("HOUSE".equals(type) && parts.length == 3) {
                String houseName = parts[1].trim();
                String ownerId = parts[2].trim();
                houses.put(houseName, new House(houseName, ownerId));
            }
        }

        for (String line : lines) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) {
                continue;
            }

            String[] parts = trimmed.split(";");
            if (parts.length < 4) {
                continue;
            }

            String type = parts[0].trim();

            if ("DEVICE".equals(type) && parts.length == 4) {
                String houseName = parts[1].trim();
                String deviceId = parts[2].trim();
                String section = parts[3].trim();

                House house = houses.get(houseName);
                if (house != null) {
                    Device device = new Device(houseName, deviceId, section);
                    house.getDevices().put(deviceId, device);
                }
            }

            if ("PERM".equals(type)) {
                String houseName = parts[1].trim();
                String userId = parts[2].trim();

                House house = houses.get(houseName);
                if (house == null) {
                    continue;
                }

                if (parts.length == 4 && "ALL".equals(parts[3].trim())) {
                    Permission permission = new Permission(userId, true, Set.of());
                    house.getPermissions().put(userId, permission);
                }

                if (parts.length == 5 && "SECTION".equals(parts[3].trim())) {
                    String[] rawSections = parts[4].trim().split(",");
                    Set<String> sections = new HashSet<>();

                    for (String section : rawSections) {
                        String s = section.trim();
                        if (!s.isEmpty()) {
                            sections.add(s);
                        }
                    }

                    Permission permission = new Permission(userId, false, sections);
                    house.getPermissions().put(userId, permission);
                }
            }
        }

        Map<String, Device> savedStates = deviceStateRepository.loadDeviceStates();
        for (Device savedDevice : savedStates.values()) {
            House house = houses.get(savedDevice.getHouseName());
            if (house == null) {
                continue;
            }

            Device houseDevice = house.getDevices().get(savedDevice.getDeviceId());
            if (houseDevice == null) {
                continue;
            }

            houseDevice.setLastValue(savedDevice.getLastValue());
            houseDevice.setLastTimestamp(savedDevice.getLastTimestamp());
        }

        return houses;
    }

    public synchronized void appendHouse(House house) throws Exception {
        String currentContent = readPlaintextContent();

        StringBuilder updated = new StringBuilder(currentContent);
        updated.append("HOUSE;")
                .append(house.getName())
                .append(";")
                .append(house.getOwnerId())
                .append(System.lineSeparator());

        writeEncryptedContent(updated.toString());
    }

    private String readPlaintextContent() throws Exception {
        if (!Files.exists(housesFilePath)) {
            writeEncryptedContent("");
            return "";
        }

        byte[] encryptedBytes = Files.readAllBytes(housesFilePath);

        if (encryptedBytes.length == 0) {
            writeEncryptedContent("");
            return "";
        }

        byte[] plaintextBytes = fileCrypto.decrypt(encryptedBytes);

        IntegrityUtils.verifyIntegrityOrFail(housesFilePath, plaintextBytes);
        return new String(plaintextBytes, StandardCharsets.UTF_8);
    }

    private void writeEncryptedContent(String plaintext) throws Exception {
        byte[] plaintextBytes = plaintext.getBytes(StandardCharsets.UTF_8);
        byte[] encryptedBytes = fileCrypto.encrypt(plaintextBytes);

        Files.write(housesFilePath, encryptedBytes);
        IntegrityUtils.writeHashFileForBytes(housesFilePath, plaintextBytes);
    }
}
