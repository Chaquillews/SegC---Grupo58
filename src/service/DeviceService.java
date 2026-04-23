package service;

import common.ResponseCode;
import model.Device;
import model.House;
import model.Permission;
import storage.DeviceRepository;
import storage.SectionCounterRepository;

public class DeviceService {

    private final HouseService houseService;
    private final DeviceRepository deviceRepository;
    private final SectionCounterRepository sectionCounterRepository;

    public DeviceService(
            HouseService houseService,
            DeviceRepository deviceRepository,
            SectionCounterRepository sectionCounterRepository
    ) {
        this.houseService = houseService;
        this.deviceRepository = deviceRepository;
        this.sectionCounterRepository = sectionCounterRepository;
    }

    public synchronized ResponseCode registerDevice(
            String requesterUserId,
            String houseName,
            String section
    ) throws Exception {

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

    public synchronized ResponseCode validateSecureCommand(
            String requesterUserId,
            String houseName,
            String deviceId
    ) {
        House house = houseService.getHouse(houseName);
        if (house == null) {
            return ResponseCode.NOHM;
        }

        Device device = house.getDevices().get(deviceId);
        if (device == null) {
            return ResponseCode.NOD;
        }

        if (house.getOwnerId().equals(requesterUserId)) {
            return ResponseCode.OK;
        }

        Permission permission = house.getPermissions().get(requesterUserId);
        if (permission == null) {
            return ResponseCode.NOPERM;
        }

        if (permission.isAllAccess()) {
            return ResponseCode.OK;
        }

        if (permission.getSections().contains(device.getSection())) {
            return ResponseCode.OK;
        }

        return ResponseCode.NOPERM;
    }

    public synchronized String getDeviceSection(String houseName, String deviceId) {
        House house = houseService.getHouse(houseName);
        if (house == null) {
            return null;
        }

        Device device = house.getDevices().get(deviceId);
        if (device == null) {
            return null;
        }

        return device.getSection();
    }

    public synchronized boolean deviceExists(String houseName, String deviceId) {
        House house = houseService.getHouse(houseName);
        if (house == null) {
            return false;
        }

        return house.getDevices().containsKey(deviceId);
    }
}