package model;

public class Device {
    private final String houseName;
    private final String deviceId;
    private final String section;
    private int lastValue;
    private String lastTimestamp;

    public Device(String houseName, String deviceId, String section) {
        this.houseName = houseName;
        this.deviceId = deviceId;
        this.section = section;
        this.lastValue = -1;
        this.lastTimestamp = "";
    }

    public String getHouseName() {
        return houseName;
    }

    public String getDeviceId() {
        return deviceId;
    }

    public String getSection() {
        return section;
    }

    public int getLastValue() {
        return lastValue;
    }

    public void setLastValue(int lastValue) {
        this.lastValue = lastValue;
    }

    public String getLastTimestamp() {
        return lastTimestamp;
    }

    public void setLastTimestamp(String lastTimestamp) {
        this.lastTimestamp = lastTimestamp;
    }
}
