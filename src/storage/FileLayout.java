package storage;

import java.io.File;

import common.Constants;

public class FileLayout {

    private FileLayout(){
    }

    public static void ensureDataDirectories() {
        new File(Constants.DATA_DIR).mkdirs();
        new File(Constants.LOGS_DIR).mkdirs();
        new File(Constants.REPORTS_DIR).mkdirs();
    }
}
