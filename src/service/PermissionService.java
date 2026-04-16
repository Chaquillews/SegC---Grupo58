package service;

import java.io.IOException;
import java.util.HashSet;
import java.util.Set;

import common.ResponseCode;
import model.House;
import model.Permission;
import storage.PermissionRepository;

public class PermissionService {
    private final HouseService houseService;
    private final AuthService authService;
    private final PermissionRepository permissionRepository;

    public PermissionService(HouseService houseService, AuthService authService, PermissionRepository permissionRepository) {
        this.houseService = houseService;
        this.authService = authService;
        this.permissionRepository = permissionRepository;
    }

    public synchronized ResponseCode addPermission(String requestUserId, String targetUserId, String houseName, String scope) throws Exception {
        House house = houseService.getHouse(houseName);
        if (house == null) {
            return ResponseCode.NOHM;
        }

        if (!house.getOwnerId().equals(requestUserId)) {
            return ResponseCode.NOPERM;
        }

        if (!authService.userExists(targetUserId)) {
            return ResponseCode.NOUSER;
        }

        Permission permission;
        if ("all".equalsIgnoreCase(scope)) {
            permission = new Permission(targetUserId, true, Set.of());
        } else {
            Set<String> sections = new HashSet<>();
            sections.add(scope);
            permission = new Permission(targetUserId, false, sections);
        }

        house.getPermissions().put(targetUserId, permission);
        permissionRepository.appendPermission(houseName, permission);

        return ResponseCode.OK;
    }
}
