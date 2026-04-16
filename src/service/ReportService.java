package service;

import common.Constants;
import common.ResponseCode;
import model.Device;
import model.House;
import model.Permission;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

public class ReportService {
    private final HouseService houseService;

    public ReportService(HouseService houseService) {
        this.houseService = houseService;
    }

    public synchronized ReportResult generateRtReport(String requesterUserId, String houseName) throws IOException {
        House house = houseService.getHouse(houseName);
        if (house == null) {
            return new ReportResult(ResponseCode.NOHM, null);
        }

        boolean isOwner = house.getOwnerId().equals(requesterUserId);
        Permission permission = house.getPermissions().get(requesterUserId);

        boolean hasAnyAccess = isOwner || permission != null;
        if (!hasAnyAccess) {
            return new ReportResult(ResponseCode.NOPERM, null);
        }

        Path reportPath = Path.of(Constants.REPORTS_DIR, "RT_" + requesterUserId + "_" + houseName + ".txt");

        boolean wroteAnyLine = false;
        try (BufferedWriter writer = Files.newBufferedWriter(reportPath)) {
            for (Device device : house.getDevices().values()) {
                if (device.getLastValue() == -1 || device.getLastTimestamp().isEmpty()) {
                    continue;
                }

                if (!canAccessDevice(requesterUserId, house, device)) {
                    continue;
                }

                writer.write(device.getDeviceId()
                        + ";" + device.getLastValue()
                        + ";" + device.getLastTimestamp());
                writer.newLine();
                wroteAnyLine = true;
            }
        }

        if (!wroteAnyLine) {
            return new ReportResult(ResponseCode.NODATA, null);
        }

        return new ReportResult(ResponseCode.OK, reportPath);
    }

    public synchronized ReportResult getRhReport(String requesterUserId, String houseName, String deviceId) {
        House house = houseService.getHouse(houseName);
        if (house == null) {
            return new ReportResult(ResponseCode.NOHM, null);
        }

        Device device = house.getDevices().get(deviceId);
        if (device == null) {
            return new ReportResult(ResponseCode.NOD, null);
        }

        if (!canAccessDevice(requesterUserId, house, device)) {
            return new ReportResult(ResponseCode.NOPERM, null);
        }

        Path logPath = Path.of(Constants.LOGS_DIR, houseName + "_" + deviceId + ".csv");
        if (!Files.exists(logPath)) {
            return new ReportResult(ResponseCode.NODATA, null);
        }

        return new ReportResult(ResponseCode.OK, logPath);
    }

    public synchronized boolean houseExists(String houseName) {
        return houseService.houseExists(houseName);
    }

    public synchronized boolean deviceExists(String houseName, String deviceId) {
        House house = houseService.getHouse(houseName);
        if (house == null) {
            return false;
        }

        return house.getDevices().containsKey(deviceId);
    }

    private boolean canAccessDevice(String requesterUserId, House house, Device device) {
        if (house.getOwnerId().equals(requesterUserId)) {
            return true;
        }

        Permission permission = house.getPermissions().get(requesterUserId);
        if (permission == null) {
            return false;
        }

        if (permission.isAllAccess()) {
            return true;
        }

        return permission.getSections().contains(device.getSection());
    }
}