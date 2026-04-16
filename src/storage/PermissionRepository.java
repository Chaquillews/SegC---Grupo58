package storage;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.StringJoiner;
import java.util.Set;

import model.Permission;
import common.Constants;

public class PermissionRepository {
    private final Path housesFilePath;

    public PermissionRepository() {
        this.housesFilePath = Path.of(Constants.HOUSES_FILE);
    }

    public synchronized void appendPermission(String houseName, Permission permission) throws IOException {
        if (!Files.exists(housesFilePath)) {
            Files.createFile(housesFilePath);
        }

        try(BufferedWriter writer = Files.newBufferedWriter(housesFilePath, StandardOpenOption.APPEND)) {
            if (permission.isAllAccess()) {
                writer.write("PERM;" + houseName + ";" + permission.getUserId() + ";ALL");
            } else {
                Set<String> sections = permission.getSections();
                StringJoiner joiner = new StringJoiner(",");

                for (String section : sections) {
                    joiner.add(section);
                }

                writer.write("PERM;" + houseName + ";" + permission.getUserId() + ";SECTION;" + joiner);
            }
            writer.newLine();
        }
    }
}
