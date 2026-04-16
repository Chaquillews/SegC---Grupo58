package storage;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

import common.Constants;

public class DeviceLogRepository {
    
    public synchronized void appendLog(String houseName, String deviceId, String timestamp, int value) throws IOException {
        Path logFilePath = Path.of(Constants.LOGS_DIR, houseName + "_" + deviceId + ".csv");

        if (!Files.exists(logFilePath)) {
            try(BufferedWriter writer = Files.newBufferedWriter(logFilePath)){
                writer.write("timestamp,value");
                writer.newLine();
            }
        }

        try(BufferedWriter writer = Files.newBufferedWriter(logFilePath, StandardOpenOption.APPEND)){
            writer.write(timestamp + "," + value);
            writer.newLine();
        }
    }
}
