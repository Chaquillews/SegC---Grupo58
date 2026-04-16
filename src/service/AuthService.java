package service;

import java.io.IOException;
import java.util.Map;

import common.ResponseCode;
import model.User;
import storage.UserRepository;

public class AuthService {
    private final UserRepository userRepository;
    //private final Map<String, User> users;

    public AuthService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    public synchronized ResponseCode authenticate(String userId, String password) throws Exception {
        if (!userRepository.userExists(userId)) {
            userRepository.createUser(userId, password);
            return ResponseCode.OK_NEW_USER;
        }

        if (userRepository.validateUserPassword(userId, password)) {
            return ResponseCode.OK_USER;
        }

        return ResponseCode.WRONG_PWD;
    }

    public synchronized boolean userExists(String userId) throws Exception {
        return userRepository.userExists(userId);
    }
    
}
