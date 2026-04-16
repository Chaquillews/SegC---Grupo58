package model;

import java.util.HashSet;
import java.util.Set;

public class Permission {
    private final String userId;
    private final boolean allAccess;
    private final Set<String> sections;

    public Permission(String userId, boolean allAccess, Set<String> sections) {
        this.userId = userId;
        this.allAccess = allAccess;
        this.sections = new HashSet<>(sections);
    }

    public String getUserId() {
        return userId;
    }

    public boolean isAllAccess() {
        return allAccess;
    }

    public Set<String> getSections() {
        return new HashSet<>(sections);
    }
}
