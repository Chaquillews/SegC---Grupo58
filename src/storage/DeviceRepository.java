package storage;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

import common.Constants;
import model.Device;

public class DeviceRepository {
    private final Path houseFilePath;

    public DeviceRepository() {
        this.houseFilePath = Path.of(Constants.HOUSES_FILE);
    }

    public synchronized void appendDevice(Device device) throws IOException {
        if (!Files.exists(houseFilePath)) {
            Files.createFile(houseFilePath);
        }

        try(BufferedWriter writer = Files.newBufferedWriter(houseFilePath, StandardOpenOption.APPEND)) {
            writer.write("DEVICE;" + device.getHouseName() + ";" + device.getDeviceId() + ";" + device.getSection());
            writer.newLine();
        }
    }
}
