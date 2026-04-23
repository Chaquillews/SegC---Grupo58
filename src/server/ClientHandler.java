package server;

import common.CommandParser;
import common.EncryptedPayload;
import common.ResponseCode;
import service.AttestationService;
import service.AuthService;
import service.DeviceService;
import service.HouseService;
import service.PermissionService;
import service.ReportResult;
import service.ReportService;
import service.SectionKeyService;
import service.SecureCommandService;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;

public class ClientHandler implements Runnable {

    private final Socket clientSocket;
    private final AttestationService attestationService;
    private final AuthService authService;
    private final HouseService houseService;
    private final DeviceService deviceService;
    private final PermissionService permissionService;
    private final ReportService reportService;
    private final SectionKeyService sectionKeyService;
    private final SecureCommandService secureCommandService;

    public ClientHandler(
            Socket clientSocket,
            AttestationService attestationService,
            AuthService authService,
            HouseService houseService,
            DeviceService deviceService,
            PermissionService permissionService,
            ReportService reportService,
            SectionKeyService sectionKeyService,
            SecureCommandService secureCommandService
    ) {
        this.clientSocket = clientSocket;
        this.attestationService = attestationService;
        this.authService = authService;
        this.houseService = houseService;
        this.deviceService = deviceService;
        this.permissionService = permissionService;
        this.reportService = reportService;
        this.sectionKeyService = sectionKeyService;
        this.secureCommandService = secureCommandService;
    }

    @Override
    public void run() {
        try (
                Socket socket = clientSocket;
                DataInputStream in = new DataInputStream(socket.getInputStream());
                DataOutputStream out = new DataOutputStream(socket.getOutputStream())
        ) {
            long nonce = attestationService.generateNonce();
            out.writeLong(nonce);
            out.flush();

            String receivedHashBase64 = in.readUTF();

            ResponseCode attestationResult = attestationService.attestClient(nonce, receivedHashBase64);
            out.writeUTF(attestationResult.name());
            out.flush();

            System.out.println("Resultado da atestação: " + attestationResult);

            if (attestationResult != ResponseCode.ATTESTATION_OK) {
                System.out.println("A atestação falhou, a terminar thread.");
                return;
            }

            String authenticatedUserId = null;

            while (true) {
                String userId = in.readUTF();
                String password = in.readUTF();

                ResponseCode authResult = authService.authenticate(userId, password);
                out.writeUTF(authResult.name());
                out.flush();

                System.out.println("Resultado da autenticação: " + authResult);

                if (authResult == ResponseCode.OK_NEW_USER) {
                    int certLength = in.readInt();
                    byte[] certBytes = new byte[certLength];
                    in.readFully(certBytes);

                    Path certsDir = Path.of("data", "certs");
                    Files.createDirectories(certsDir);

                    Path certPath = certsDir.resolve(userId + ".cert");
                    Files.write(certPath, certBytes);

                    authenticatedUserId = userId;
                    System.out.println("Autenticação concluída com sucesso para: " + authenticatedUserId);
                    break;
                }

                if (authResult == ResponseCode.OK_USER) {
                    authenticatedUserId = userId;
                    System.out.println("Autenticação concluída com sucesso para: " + authenticatedUserId);
                    break;
                }
            }

            while (true) {
                String commandLine = in.readUTF();

                if ("EXIT".equalsIgnoreCase(commandLine.trim())) {
                    out.writeUTF("BYE");
                    out.flush();
                    break;
                }

                if ("SECURE_EC_INIT".equals(commandLine)) {
                    String houseName = in.readUTF();
                    String deviceId = in.readUTF();
                    String userId = in.readUTF();

                    ResponseCode validation = deviceService.validateSecureCommand(
                            userId,
                            houseName,
                            deviceId
                    );

                    if (validation != ResponseCode.OK) {
                        out.writeUTF(validation.name());
                        out.flush();
                        continue;
                    }

                    String section = deviceService.getDeviceSection(houseName, deviceId);

                    byte[] encryptedSectionKey = sectionKeyService.getEncryptedSectionKey(
                            houseName,
                            section,
                            userId
                    );

                    if (encryptedSectionKey == null) {
                        out.writeUTF("SECTION_KEY_NOT_FOUND");
                        out.flush();
                        continue;
                    }

                    out.writeUTF("OK");
                    out.writeInt(encryptedSectionKey.length);
                    out.write(encryptedSectionKey);
                    out.flush();

                    String nextMessage = in.readUTF();

                    if (!"SECURE_EC_DATA".equals(nextMessage)) {
                        out.writeUTF("NOK");
                        out.flush();
                        continue;
                    }

                    String confirmedHouse = in.readUTF();
                    String confirmedDevice = in.readUTF();

                    int ivLength = in.readInt();
                    byte[] iv = new byte[ivLength];
                    in.readFully(iv);

                    int cipherLength = in.readInt();
                    byte[] ciphertext = new byte[cipherLength];
                    in.readFully(ciphertext);

                    EncryptedPayload payload = new EncryptedPayload(iv, ciphertext);
                    String timestamp = LocalDateTime.now().toString();

                    secureCommandService.storeEncryptedCommand(
                            confirmedHouse,
                            confirmedDevice,
                            timestamp,
                            payload
                    );

                    out.writeUTF("OK_SECURE_EC");
                    out.flush();
                    continue;
                }

                if (handleFileCommand(authenticatedUserId, commandLine, out)) {
                    continue;
                }

                String response = handleCommand(authenticatedUserId, commandLine);
                out.writeUTF(response);
                out.flush();
            }

        } catch (Exception e) {
            System.out.println("Erro no atendimento ao cliente: " + e.getClass().getSimpleName());
            e.printStackTrace();
        }
    }

    private boolean handleFileCommand(
            String authenticatedUserId,
            String commandLine,
            DataOutputStream out
    ) throws Exception {
        String[] tokens = CommandParser.tokenize(commandLine);
        if (tokens.length == 0) {
            return false;
        }

        String command = tokens[0].toUpperCase();

        if ("RT".equals(command)) {
            if (tokens.length != 2) {
                out.writeUTF("NOK");
                out.flush();
                return true;
            }

            ReportResult result = reportService.generateRtReport(authenticatedUserId, tokens[1]);

            if (result.getResponseCode() != ResponseCode.OK) {
                out.writeUTF(result.getResponseCode().name());
                out.flush();
                return true;
            }

            sendFile(out, result.getFilePath());
            return true;
        }

        if ("RH".equals(command)) {
            if (tokens.length != 3) {
                out.writeUTF("NOK");
                out.flush();
                return true;
            }

            ReportResult result = reportService.getRhReport(authenticatedUserId, tokens[1], tokens[2]);

            if (result.getResponseCode() != ResponseCode.OK) {
                out.writeUTF(result.getResponseCode().name());
                out.flush();
                return true;
            }

            sendFile(out, result.getFilePath());
            return true;
        }

        return false;
    }

    private void sendFile(DataOutputStream out, Path filePath) throws Exception {
        byte[] fileBytes = Files.readAllBytes(filePath);

        out.writeUTF("OK");
        out.writeUTF(filePath.getFileName().toString());
        out.writeLong(fileBytes.length);
        out.write(fileBytes);
        out.flush();
    }

    private String handleCommand(String authenticatedUserId, String commandLine) {
        try {
            String[] tokens = CommandParser.tokenize(commandLine);
            if (tokens.length == 0) {
                return "NOK";
            }

            String command = tokens[0].toUpperCase();

            switch (command) {
                case "CREATE":
                    if (tokens.length != 2) {
                        return "NOK";
                    }
                    return houseService.createHouse(tokens[1], authenticatedUserId).name();

                case "ADD":
                    if (tokens.length != 4) {
                        return "NOK";
                    }
                    return permissionService.addPermission(
                            authenticatedUserId,
                            tokens[1],
                            tokens[2],
                            tokens[3]
                    ).name();

                case "RD":
                    if (tokens.length != 3) {
                        return "NOK";
                    }
                    return deviceService.registerDevice(authenticatedUserId, tokens[1], tokens[2]).name();

                case "EC":
                    return "NOK";

                default:
                    return "NOK";
            }
        } catch (Exception e) {
            e.printStackTrace();
            return "NOK";
        }
    }
}