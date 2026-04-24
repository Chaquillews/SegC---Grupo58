package service;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import common.EncryptedPayload;
import common.ResponseCode;
import model.Device;
import model.House;
import model.Permission;
import storage.EncryptedDeviceLogRepository;
import storage.EncryptedDeviceStateRepository;

public class SecureReportSevice {

    public static class SecureRtEntry {
        private final String deviceId;
        private final String section;
        private final String timestamp;
        private final EncryptedPayload payload;
        private final byte[] encryptedSectionKey;

        public SecureRtEntry(String deviceId,
                             String section,
                             String timestamp,
                             EncryptedPayload payload,
                             byte[] encryptedSectionKey) {
            this.deviceId = deviceId;
            this.section = section;
            this.timestamp = timestamp;
            this.payload = payload;
            this.encryptedSectionKey = encryptedSectionKey;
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

        public byte[] getEncryptedSectionKey() {
            return encryptedSectionKey;
        }
    }

    public static class SecureRhEntry {
        private final String timestamp;
        private final EncryptedPayload payload;
        private final byte[] encryptedSectionKey;

        public SecureRhEntry(String timestamp, EncryptedPayload payload, byte[] encryptedSectionKey) {
            this.timestamp = timestamp;
            this.payload = payload;
            this.encryptedSectionKey = encryptedSectionKey;
        }

        public String getTimestamp() {
            return timestamp;
        }

        public EncryptedPayload getPayload() {
            return payload;
        }

        public byte[] getEncryptedSectionKey() {
            return encryptedSectionKey;
        }
    }

    public static class SecureRtResult {
        private final ResponseCode responseCode;
        private final List<SecureRtEntry> entries;

        public SecureRtResult(ResponseCode responseCode, List<SecureRtEntry> entries) {
            this.responseCode = responseCode;
            this.entries = entries;
        }

        public ResponseCode getResponseCode() {
            return responseCode;
        }

        public List<SecureRtEntry> getEntries() {
            return entries;
        }
    }

    public static class SecureRhResult {
        private final ResponseCode responseCode;
        private final String section;
        private final List<SecureRhEntry> entries;

        public SecureRhResult(ResponseCode responseCode,
                              String section,
                              List<SecureRhEntry> entries) {
            this.responseCode = responseCode;
            this.section = section;
            this.entries = entries;
        }

        public ResponseCode getResponseCode() {
            return responseCode;
        }

        public String getSection() {
            return section;
        }

        public List<SecureRhEntry> getEntries() {
            return entries;
        }
    }

    private final HouseService houseService;
    private final SectionKeyService sectionKeyService;
    private final EncryptedDeviceStateRepository encryptedDeviceStateRepository;
    private final EncryptedDeviceLogRepository encryptedDeviceLogRepository;

    public SecureReportSevice(HouseService houseService, SectionKeyService sectionKeyService, EncryptedDeviceStateRepository encryptedDeviceStateRepository, EncryptedDeviceLogRepository encryptedDeviceLogRepository) {
        this.houseService = houseService;
        this.sectionKeyService = sectionKeyService;
        this.encryptedDeviceStateRepository = encryptedDeviceStateRepository;
        this.encryptedDeviceLogRepository = encryptedDeviceLogRepository;
    }

    public synchronized SecureRtResult getSecureRt(String userId, String houseName) throws Exception {
        House house = houseService.getHouse(houseName);

        if (house == null) {
            return new SecureRtResult(ResponseCode.NOHM, List.of());
        }

        Map<String, EncryptedDeviceStateRepository.EncryptedDeviceState> states =
                encryptedDeviceStateRepository.loadAllEncryptedStates();

        List<SecureRtEntry> result = new ArrayList<>();

        for (EncryptedDeviceStateRepository.EncryptedDeviceState state : states.values()) {
            if (!state.getHouseName().equals(houseName)) {
                continue;
            }

            String section = state.getSection();

            if (!hasPermission(userId, house, section)) {
                continue;
            }

            byte[] encryptedSectionKey =
                    sectionKeyService.getEncryptedSectionKey(houseName, section, userId);

            if (encryptedSectionKey == null) {
                continue;
            }

            result.add(new SecureRtEntry(
                    state.getDeviceId(),
                    section,
                    state.getTimestamp(),
                    state.getPayload(),
                    encryptedSectionKey
            ));
        }

        if (result.isEmpty()) {
            return new SecureRtResult(ResponseCode.NODATA, List.of());
        }

        return new SecureRtResult(ResponseCode.OK, result);
    }

    public synchronized SecureRhResult getSecureRh(String userId, String houseName, String deviceId) throws Exception {
        House house = houseService.getHouse(houseName);

        if (house == null) {
            return new SecureRhResult(ResponseCode.NOHM, null, List.of());
        }

        Device device = house.getDevices().get(deviceId);

        if (device == null) {
            return new SecureRhResult(ResponseCode.NOD, null, List.of());
        }

        String section = device.getSection();

        if (!hasPermission(userId, house, section)) {
            return new SecureRhResult(ResponseCode.NOPERM, section, List.of());
        }

        byte[] encryptedSectionKey =
                sectionKeyService.getEncryptedSectionKey(houseName, section, userId);

        if (encryptedSectionKey == null) {
            return new SecureRhResult(ResponseCode.NOPERM, section, List.of());
        }

        List<EncryptedDeviceLogRepository.EncryptedLogEntry> logs =
                encryptedDeviceLogRepository.readEncryptedLog(houseName, deviceId);

        if (logs.isEmpty()) {
            return new SecureRhResult(ResponseCode.NODATA, section, List.of());
        }

        List<SecureRhEntry> result = new ArrayList<>();

        for (EncryptedDeviceLogRepository.EncryptedLogEntry log : logs) {
            result.add(new SecureRhEntry(
                    log.getTimestamp(),
                    log.getPayload(),
                    encryptedSectionKey
            ));
        }

        return new SecureRhResult(ResponseCode.OK, section, result);
    }

    private boolean hasPermission(String userId, House house, String section) {
        if (house.getOwnerId().equals(userId)) {
            return true;
        }

        Permission permission = house.getPermissions().get(userId);

        if (permission == null) {
            return false;
        }

        if (permission.isAllAccess()) {
            return true;
        }

        return permission.getSections().contains(section);
    }
}
