package model;

import java.util.HashMap;
import java.util.Map;

public class House {
    private final String name;
    private final String ownerId;
    private final Map<String, Permission> permissions;
    private final Map<String, Device> devices;
    private final Map<String, Integer> sectionCounters;

    public House(String name, String ownerId) {
        this.name = name;
        this.ownerId =ownerId;
        this.permissions = new HashMap<>();
        this.devices = new HashMap<>();
        this.sectionCounters = new HashMap<>();
    }

    public String getName() {
        return name;
    }

    public String getOwnerId() {
        return ownerId;
    }

    public Map<String, Permission> getPermissions() {
        return permissions;
    }

    public Map<String, Device> getDevices() {
        return devices;
    }

    public Map<String, Integer> getSectionCounters() {
        return sectionCounters;
    }
}
