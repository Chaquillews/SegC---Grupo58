package common;

public final class Constants {
    public static final int DEFAULT_PORT = 22345;

    public static final String DATA_DIR = "data";
    public static final String USERS_FILE = DATA_DIR + "/users.txt";
    public static final String HOUSES_FILE = DATA_DIR + "/houses.txt";
    public static final String DEVICE_STATE_FILE = DATA_DIR + "/device_state.txt";
    public static final String SECTION_COUNTERS_FILE = DATA_DIR + "/section_counters.txt";
    public static final String ATTESTATION_FILE = DATA_DIR + "/attestation.txt";
    public static final String PBE_SALT_FILE = DATA_DIR + "/pbe.salt";
    public static final String LOGS_DIR = DATA_DIR + "/logs";
    public static final String REPORTS_DIR = DATA_DIR + "/reports";

    private Constants() {
    }

}