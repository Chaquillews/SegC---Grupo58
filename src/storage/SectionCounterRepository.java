package storage;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import common.Constants;
import common.IntegrityUtils;

public class SectionCounterRepository {
    private final Path countersFilePath;

    public SectionCounterRepository() {
        this.countersFilePath = Path.of(Constants.SECTION_COUNTERS_FILE);
    }

    public synchronized Map<String, Integer> loadCounters() throws Exception {
        Map<String, Integer> counters = new HashMap<>();

        if (!Files.exists(countersFilePath)) {
            Files.createFile(countersFilePath);
            IntegrityUtils.writeHashFile(countersFilePath);
            return counters;
        }

        IntegrityUtils.verifyIntegrityOrFail(countersFilePath);

        List<String> lines = Files.readAllLines(countersFilePath);
        for (String line : lines) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) {
                continue;
            }

            String[] parts = trimmed.split(";");
            if (parts.length != 3) {
                continue;
            }

            String houseName = parts[0].trim();
            String section = parts[1].trim();

            int counter;
            try {
                counter = Integer.parseInt(parts[2].trim());
            } catch (NumberFormatException e) {
                continue;
            }

            counters.put(houseName + ":" + section, counter);
        }

        return counters;
    }

    private synchronized void saveAllCounters(Map<String, Integer> counters) throws Exception {
        Files.writeString(countersFilePath, "");

        try (BufferedWriter writer = Files.newBufferedWriter(
                countersFilePath,
                StandardOpenOption.APPEND)) {

            for (Map.Entry<String, Integer> entry : counters.entrySet()) {
                String[] parts = entry.getKey().split(":");
                String houseName = parts[0];
                String section = parts[1];
                int counter = entry.getValue();

                writer.write(houseName + ";" + section + ";" + counter);
                writer.newLine();
            }
        }

        IntegrityUtils.writeHashFile(countersFilePath);
    }

    public synchronized void initializeHouseCounters(String houseName) throws Exception {
        Map<String, Integer> counters = loadCounters();

        String[] sections = {"P", "S", "E", "G", "L", "M"};
        for (String section : sections) {
            String key = houseName + ":" + section;
            counters.putIfAbsent(key, 1);
        }

        saveAllCounters(counters);
    }

    public synchronized int getNextCounter(String houseName, String section) throws Exception {
        Map<String, Integer> counters = loadCounters();
        String key = houseName + ":" + section;
        return counters.getOrDefault(key, 1);
    }

    public synchronized void incrementCounter(String houseName, String section) throws Exception {
        Map<String, Integer> counters = loadCounters();
        String key = houseName + ":" + section;
        int nextValue = counters.getOrDefault(key, 1) + 1;
        counters.put(key, nextValue);
        saveAllCounters(counters);
    }
}
