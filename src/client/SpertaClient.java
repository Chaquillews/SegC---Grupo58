package client;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Scanner;

import common.CertificateUtils;
import common.Constants;
import common.HashUtils;

public class SpertaClient {
    private static void printMenu() {
        System.out.println("Comandos disponíveis:");
        System.out.println("CREATE <hm>           # Criar casa <hm> - utilizador é Owner");
        System.out.println("ADD <user1> <hm> <s>  # Adicionar utilizador <user1> à casa <hm>, seção <s>");
        System.out.println("RD <hm> <s>           # Registar um dispositivo na casa <hm>, na seção <s>");
        System.out.println("EC <hm> <d> <int>     # Enviar valor <int> ao dispositivo <d> da casa <hm>");
        System.out.println("RT <hm>               # Receber informação sobre o último comando dos dispositivos");
        System.out.println("RH <hm> <d>           # Receber histórico (.csv) do dispositivo <d>");
        System.out.println("EXIT                  # Terminar sessão");
    }

    public static void main(String[] args) {
        if (args.length != 7) {
            System.out.println("Uso: SpertaClient <serverAddress> <truststore> <password-truststore> <keystore> <password-keystore> <user-id> <password>");
            return;
        }

        String serverAddress = args[0];
        String truststorePath = args[1];
        String truststorePassword = args[2];
        String keystorePath = args[3];
        String keystorePassword = args[4];
        String userId = args[5];
        String password = args[6];

        String host = serverAddress;
        int port = Constants.DEFAULT_PORT;

        if (serverAddress.contains(":")) {
            String[] parts = serverAddress.split(":");
            host = parts[0];
            port = Integer.parseInt(parts[1]);
        }

        ClientConnection connection = new ClientConnection(
                host,
                port,
                truststorePath,
                truststorePassword,
                keystorePath,
                keystorePassword
        );

        Scanner scanner = new Scanner(System.in);

        try {
            System.out.println("Cliente a ligar a " + host + ":" + port);
            System.out.println("Utilizador: " + userId);
            System.out.println("Truststore: " + truststorePath);
            System.out.println("Keystore: " + keystorePath);

            connection.connect();

            long nonce = connection.receiveNonce();
            Path clientJarPath = Path.of("sperta-client.jar");
            byte[] clientJarBytes = Files.readAllBytes(clientJarPath);

            byte[] nonceBytes = HashUtils.longToBytes(nonce);
            byte[] payload = HashUtils.concat(nonceBytes, clientJarBytes);
            String hashBase64 = HashUtils.sha256Base64(payload);

            String attestationResponse = connection.sendAttestationHash(hashBase64);

            if ("ATTESTATION_FAILED".equals(attestationResponse)) {
                System.out.println("ATTESTATION FAILED");
                return;
            }

            String authResponse;

            while (true) {
                authResponse = connection.authenticate(userId, password);

                if ("WRONG_PWD".equals(authResponse)) {
                    System.out.println("WRONG-PWD");
                    System.out.print("Nova password: ");
                    password = scanner.nextLine();
                    continue;
                }

                if ("OK_NEW_USER".equals(authResponse)) {
                    System.out.println("OK-NEW-USER");
                    byte[] certificateBytes = CertificateUtils.exportCertificateBytes(
                            keystorePath,
                            keystorePassword
                    );

                    connection.sendCertificate(certificateBytes);
                    break;
                }

                if ("OK_USER".equals(authResponse)) {
                    System.out.println("OK-USER");
                    break;
                }

                System.out.println("Resposta inesperada: " + authResponse);
                return;
            }

            File reportsDir = new File(Constants.REPORTS_DIR);
            reportsDir.mkdirs();

            printMenu();

            while (true) {
                System.out.print("> ");
                String commandLine = scanner.nextLine().trim();

                if (commandLine.isEmpty()) {
                    continue;
                }

                String upper = commandLine.toUpperCase();
                String response;

                if (upper.startsWith("EC ")) {
                    response = connection.handleSecureEc(commandLine, userId);
                } else if (upper.startsWith("RT ") || upper.startsWith("RH ")) {
                    response = connection.sendFileCommand(commandLine, Constants.REPORTS_DIR);
                } else {
                    response = connection.sendCommand(commandLine);
                }

                System.out.println(response);

                if ("EXIT".equalsIgnoreCase(commandLine)) {
                    break;
                }
            }

        } catch (Exception e) {
            System.out.println("Erro ao ligar ao servidor: " + e.getMessage());
        } finally {
            connection.close();
            scanner.close();
        }
    }
}