package service;

import common.ResponseCode;
import model.Device;
import model.House;
import model.Permission;
import storage.DeviceLogRepository;
import storage.DeviceRepository;
import storage.DeviceStateRepository;
import storage.SectionCounterRepository;

import java.io.IOException;
import java.time.LocalDateTime;

public class DeviceService {

    private final HouseService houseService;
    private final DeviceRepository deviceRepository;
    private final SectionCounterRepository sectionCounterRepository;
    private final DeviceStateRepository deviceStateRepository;
    private final DeviceLogRepository deviceLogRepository;

    public DeviceService(HouseService houseService, DeviceRepository deviceRepository, SectionCounterRepository sectionCounterRepository, DeviceStateRepository deviceStateRepository, DeviceLogRepository deviceLogRepository) {
        this.houseService = houseService;
        this.deviceRepository = deviceRepository;
        this.sectionCounterRepository = sectionCounterRepository;
        this.deviceStateRepository = deviceStateRepository;
        this.deviceLogRepository = deviceLogRepository;
    }

    public synchronized ResponseCode registerDevice(String requesterUserId, String houseName, String section) throws Exception {

        House house = houseService.getHouse(houseName);
        if (house == null) {
            return ResponseCode.NOHM;
        }

        if (!house.getOwnerId().equals(requesterUserId)) {
            return ResponseCode.NOPERM;
        }

        int counter = sectionCounterRepository.getNextCounter(houseName, section);
        if (counter == -1) {
            return ResponseCode.NOK;
        }

        String deviceId = section + counter;
        Device device = new Device(houseName, deviceId, section);

        house.getDevices().put(deviceId, device);
        deviceRepository.appendDevice(device);
        sectionCounterRepository.incrementCounter(houseName, section);

        return ResponseCode.OK;
    }

    public synchronized ResponseCode executeCommand(String requesterUserId, String houseName, String deviceId, int value) throws Exception {
        if (value < 0 || value > 600) {
            return ResponseCode.NOK;
        }

        House house = houseService.getHouse(houseName);
        if (house == null) {
            return ResponseCode.NOHM;
        }

        Device device = house.getDevices().get(deviceId);
        if (device == null) {
            return ResponseCode.NOD;
        }

        boolean allowed = false;

        if (house.getOwnerId().equals(requesterUserId)) {
            allowed = true;
        } else {
            Permission permission = house.getPermissions().get(requesterUserId);
            if (permission != null) {
                if (permission.isAllAccess()) {
                    allowed = true;
                } else if (permission.getSections().contains(device.getSection())) {
                    allowed = true;
                }
            }
        }

        if (!allowed) {
            return ResponseCode.NOPERM;
        }

        String timestamp = LocalDateTime.now().toString();

        device.setLastValue(value);
        device.setLastTimestamp(timestamp);

        deviceStateRepository.updateDeviceState(device);
        deviceLogRepository.appendLog(houseName, deviceId, timestamp, value);

        return ResponseCode.OK;
    }
}
