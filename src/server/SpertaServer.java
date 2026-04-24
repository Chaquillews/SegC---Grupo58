package server;

import java.nio.file.Files;
import java.nio.file.Path;

import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

import common.Constants;
import common.PbeFileCrypto;
import common.TlsUtils;
import service.AttestationService;
import service.AuthService;
import service.DeviceService;
import service.HouseService;
import service.PermissionService;
import service.ReportService;
import service.SectionKeyService;
import service.SecureCommandService;
import storage.DeviceRepository;
import storage.EncryptedDeviceLogRepository;
import storage.EncryptedDeviceStateRepository;
import storage.FileLayout;
import storage.HouseRepository;
import storage.PermissionRepository;
import storage.SectionCounterRepository;
import storage.SectionKeyRepository;
import storage.UserRepository;
import service.SecureReportSevice;

public class SpertaServer {
    public static void main(String[] args) {
        int port = Constants.DEFAULT_PORT;
        String cipherPassword;
        String serverKeystorePath;
        String serverKeystorePassword;

        if (args.length == 3) {
            cipherPassword = args[0];
            serverKeystorePath = args[1];
            serverKeystorePassword = args[2];
        } else if (args.length == 4) {
            port = Integer.parseInt(args[0]);
            cipherPassword = args[1];
            serverKeystorePath = args[2];
            serverKeystorePassword = args[3];
        } else {
            System.out.println("Uso: SpertaServer [port] <password-cifra> <keystore> <password-keystore>");
            return;
        }

        try {
            FileLayout.ensureDataDirectories();

            System.out.println("SpertaServer a iniciar...");
            System.out.println("Porto: " + port);
            System.out.println("Keystore do servidor: " + serverKeystorePath);

            PbeFileCrypto fileCrypto = new PbeFileCrypto(
                    cipherPassword,
                    Path.of(Constants.PBE_SALT_FILE)
            );

            AttestationService attestationService = new AttestationService(fileCrypto);

            if (!Files.exists(Path.of(Constants.ATTESTATION_FILE))) {
                attestationService.initializeReferenceJarPath("sperta-client.jar");
            }

            UserRepository userRepository = new UserRepository();
            AuthService authService = new AuthService(userRepository);

            HouseRepository houseRepository = new HouseRepository(fileCrypto);
            SectionCounterRepository sectionCounterRepository = new SectionCounterRepository();
            HouseService houseService = new HouseService(houseRepository, sectionCounterRepository);

            DeviceRepository deviceRepository = new DeviceRepository();

            DeviceService deviceService = new DeviceService(
                    houseService,
                    deviceRepository,
                    sectionCounterRepository
            );

            PermissionRepository permissionRepository = new PermissionRepository();
            PermissionService permissionService = new PermissionService(
                    houseService,
                    authService,
                    permissionRepository
            );

            ReportService reportService = new ReportService(houseService);

            SectionKeyRepository sectionKeyRepository = new SectionKeyRepository();
            SectionKeyService sectionKeyService = new SectionKeyService(sectionKeyRepository);

            EncryptedDeviceStateRepository encryptedDeviceStateRepository =
                    new EncryptedDeviceStateRepository();
            EncryptedDeviceLogRepository encryptedDeviceLogRepository =
                    new EncryptedDeviceLogRepository();

            SecureCommandService secureCommandService = new SecureCommandService(
                houseService,
                deviceService,
                encryptedDeviceStateRepository,
                encryptedDeviceLogRepository
            );

            SecureReportSevice secureReportSevice = new SecureReportSevice(houseService, 
                sectionKeyService, 
                encryptedDeviceStateRepository, 
                encryptedDeviceLogRepository
            );

            SSLServerSocket serverSocket = TlsUtils.createServerSocket(
                    port,
                    serverKeystorePath,
                    serverKeystorePassword
            );

            System.out.println("SpertaServer a escutar em TLS no porto " + port + "...");

            while (true) {
                SSLSocket clientSocket = (SSLSocket) serverSocket.accept();
                System.out.println("Novo cliente ligado: " + clientSocket.getInetAddress());

                Thread thread = new Thread(
                        new ClientHandler(
                                clientSocket,
                                attestationService,
                                authService,
                                houseService,
                                deviceService,
                                permissionService,
                                reportService,
                                sectionKeyService,
                                secureCommandService,
                                secureReportSevice
                        )
                );
                thread.start();
            }

        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
