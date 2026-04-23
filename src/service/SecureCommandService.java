package service;

import common.EncryptedPayload;
import common.ResponseCode;
import model.Device;
import model.House;
import storage.EncryptedDeviceLogRepository;
import storage.EncryptedDeviceStateRepository;

public class SecureCommandService {

    private final HouseService houseService;
    private final DeviceService deviceService;
    private final EncryptedDeviceStateRepository encryptedDeviceStateRepository;
    private final EncryptedDeviceLogRepository encryptedDeviceLogRepository;

    public SecureCommandService(
            HouseService houseService,
            DeviceService deviceService,
            EncryptedDeviceStateRepository encryptedDeviceStateRepository,
            EncryptedDeviceLogRepository encryptedDeviceLogRepository
    ) {
        this.houseService = houseService;
        this.deviceService = deviceService;
        this.encryptedDeviceStateRepository = encryptedDeviceStateRepository;
        this.encryptedDeviceLogRepository = encryptedDeviceLogRepository;
    }

    public synchronized ResponseCode storeEncryptedCommand(
            String houseName,
            String deviceId,
            String timestamp,
            EncryptedPayload payload
    ) throws Exception {

        House house = houseService.getHouse(houseName);
        if (house == null) {
            return ResponseCode.NOHM;
        }

        Device device = house.getDevices().get(deviceId);
        if (device == null) {
            return ResponseCode.NOD;
        }

        String section = device.getSection();

        encryptedDeviceStateRepository.saveOrUpdateEncryptedState(
                houseName,
                deviceId,
                section,
                timestamp,
                payload
        );

        encryptedDeviceLogRepository.appendEncryptedLog(
                houseName,
                deviceId,
                timestamp,
                payload
        );

        device.setLastTimestamp(timestamp);

        return ResponseCode.OK;
    }
}