package client;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;

import javax.crypto.SecretKey;
import javax.net.ssl.SSLSocket;

import common.AsymmetricCryptoUtil;
import common.EncryptedPayload;
import common.SymmetricCryptoUtil;
import common.TlsUtils;

public class ClientConnection {
    private final String host;
    private final int port;

    private final String truststorePath;
    private final String truststorePassword;
    private final String keystorePath;
    private final String keystorePassword;

    private SSLSocket socket;
    private DataOutputStream out;
    private DataInputStream in;

    public ClientConnection(
            String host,
            int port,
            String truststorePath,
            String truststorePassword,
            String keystorePath,
            String keystorePassword
    ) {
        this.host = host;
        this.port = port;
        this.truststorePath = truststorePath;
        this.truststorePassword = truststorePassword;
        this.keystorePath = keystorePath;
        this.keystorePassword = keystorePassword;
    }

    public void connect() throws Exception {
        this.socket = TlsUtils.createClientSocket(host, port, truststorePath, truststorePassword);
        this.out = new DataOutputStream(socket.getOutputStream());
        this.in = new DataInputStream(socket.getInputStream());
    }

    public long receiveNonce() throws IOException {
        return in.readLong();
    }

    public String sendAttestationHash(String hashBase64) throws IOException {
        out.writeUTF(hashBase64);
        out.flush();
        return in.readUTF();
    }

    public String authenticate(String userId, String password) throws IOException {
        out.writeUTF(userId);
        out.writeUTF(password);
        out.flush();
        return in.readUTF();
    }

    public String sendCommand(String commandLine) throws IOException {
        out.writeUTF(commandLine);
        out.flush();
        return in.readUTF();
    }

    public String sendFileCommand(String commandLine, String targetDirectory) throws IOException {
        out.writeUTF(commandLine);
        out.flush();

        String status = in.readUTF();
        if (!"OK".equals(status)) {
            return status;
        }

        String fileName = in.readUTF();
        long fileSize = in.readLong();

        byte[] buffer = new byte[4096];
        long remaining = fileSize;

        try (FileOutputStream fos = new FileOutputStream(targetDirectory + "/" + fileName)) {
            while (remaining > 0) {
                int bytesToRead = (int) Math.min(buffer.length, remaining);
                int bytesRead = in.read(buffer, 0, bytesToRead);

                if (bytesRead == -1) {
                    throw new IOException("Ligação terminada durante receção de ficheiro.");
                }

                fos.write(buffer, 0, bytesRead);
                remaining -= bytesRead;
            }
        }

        return "OK";
    }

    public void sendCertificate(byte[] certificateBytes) throws IOException {
        out.writeInt(certificateBytes.length);
        out.write(certificateBytes);
        out.flush();
    }

    public String handleSecureEc(String commandLine, String userId) throws Exception {
        String[] parts = commandLine.trim().split("\\s+");
        if (parts.length != 4) {
            return "NOK";
        }

        String houseName = parts[1];
        String deviceId = parts[2];
        String valueString = parts[3];

        int value;
        try {
            value = Integer.parseInt(valueString);
        } catch (NumberFormatException e) {
            return "NOK";
        }

        out.writeUTF("SECURE_EC_INIT");
        out.writeUTF(houseName);
        out.writeUTF(deviceId);
        out.writeUTF(userId);
        out.flush();

        String status = in.readUTF();
        if (!"OK".equals(status)) {
            return status;
        }

        int encryptedKeyLength = in.readInt();
        if (encryptedKeyLength <= 0) {
            return "SECTION_KEY_NOT_FOUND";
        }

        byte[] encryptedSectionKey = new byte[encryptedKeyLength];
        in.readFully(encryptedSectionKey);

        PrivateKey privateKey = AsymmetricCryptoUtil.loadPrivateKey(
                keystorePath,
                keystorePassword,
                userId
        );

        byte[] sectionKeyBytes = AsymmetricCryptoUtil.decryptWithPrivateKey(
                encryptedSectionKey,
                privateKey
        );

        SecretKey sectionKey = AsymmetricCryptoUtil.bytesToSecretKey(sectionKeyBytes);

        EncryptedPayload payload = SymmetricCryptoUtil.encrypt(
                String.valueOf(value).getBytes(StandardCharsets.UTF_8),
                sectionKey
        );

        out.writeUTF("SECURE_EC_DATA");
        out.writeUTF(houseName);
        out.writeUTF(deviceId);

        out.writeInt(payload.getIv().length);
        out.write(payload.getIv());

        out.writeInt(payload.getCiphertext().length);
        out.write(payload.getCiphertext());

        out.flush();

        return in.readUTF();
    }

    public String sendEncryptedSectionKey(String houseName, String section, String userId, byte[] encryptedKey) throws IOException {
        out.writeUTF("STORE_SECTION_KEY");
        out.writeUTF(houseName);
        out.writeUTF(section);
        out.writeUTF(userId);

        out.writeInt(encryptedKey.length);
        out.write(encryptedKey);
        out.flush();

        return in.readUTF();
    }

    public byte[] requestUserCertificate(String targetUserId) throws IOException {
        out.writeUTF("GET_USER_CERT");
        out.writeUTF(targetUserId);
        out.flush();

        String status = in.readUTF();

        if (!"OK".equals(status)) {
            return null;
        }

        int certLength = in.readInt();
        byte[] certBytes = new byte[certLength];
        in.readFully(certBytes);

        return certBytes;
    }

    public byte[] requestOwnEncryptedSectionKey(String houseName, String section) throws IOException {
        out.writeUTF("GET_SECTION_KEY");
        out.writeUTF(houseName);
        out.writeUTF(section);
        out.flush();    

        String status = in.readUTF();

        if (!"OK".equals(status)) {
            return null;
        }

        int keyLength = in.readInt();
        byte[] encryptedKey = new byte[keyLength];
        in.readFully(encryptedKey);

        return encryptedKey;
    }

    public String handleSecureRt(String commandLine, String userId) throws Exception {
        String[] parts = commandLine.trim().split("\\s+");

        if (parts.length != 2) {
            return "NOK";
        }

        String houseName = parts[1];

        out.writeUTF(commandLine);
        out.flush();

        String status = in.readUTF();

        if (!"OK_SECURE_RT".equals(status)) {
            return status;
        }

        String confirmedHouse = in.readUTF();
        int count = in.readInt();

        StringBuilder report = new StringBuilder();

        for (int i = 0; i < count; i++) {
            String deviceId = in.readUTF();
            String section = in.readUTF();
            String timestamp = in.readUTF();

            int keyLength = in.readInt();
            byte[] encryptedSectionKey = new byte[keyLength];
            in.readFully(encryptedSectionKey);

            int ivLength = in.readInt();
            byte[] iv = new byte[ivLength];
            in.readFully(iv);

            int cipherLength = in.readInt();
            byte[] ciphertext = new byte[cipherLength];
            in.readFully(ciphertext);

            PrivateKey privateKey = AsymmetricCryptoUtil.loadPrivateKey(
                    keystorePath,
                    keystorePassword,
                    userId
            );

            byte[] sectionKeyBytes =
                    AsymmetricCryptoUtil.decryptWithPrivateKey(encryptedSectionKey, privateKey);

            SecretKey sectionKey =
                    AsymmetricCryptoUtil.bytesToSecretKey(sectionKeyBytes);

            EncryptedPayload payload = new EncryptedPayload(iv, ciphertext);

            byte[] plaintextBytes = SymmetricCryptoUtil.decrypt(payload, sectionKey);
            String value = new String(plaintextBytes, StandardCharsets.UTF_8);

            report.append(deviceId)
                    .append(";")
                    .append(value)
                    .append(";")
                    .append(timestamp)
                    .append(System.lineSeparator());
        }

        Files.createDirectories(Path.of("data", "reports"));

        Path reportPath = Path.of(
                "data",
                "reports",
                "RT_" + userId + "_" + confirmedHouse + ".txt"
        );

        Files.writeString(reportPath, report.toString());

        return "OK";
    }

    public String handleSecureRh(String commandLine, String userId) throws Exception {
        String[] parts = commandLine.trim().split("\\s+");

        if (parts.length != 3) {
            return "NOK";
        }

        out.writeUTF(commandLine);
        out.flush();

        String status = in.readUTF();

        if (!"OK_SECURE_RH".equals(status)) {
            return status;
        }

        String houseName = in.readUTF();
        String deviceId = in.readUTF();
        String section = in.readUTF();
        int count = in.readInt();

        StringBuilder report = new StringBuilder();
        report.append("timestamp,value").append(System.lineSeparator());

        for (int i = 0; i < count; i++) {
            String timestamp = in.readUTF();

            int keyLength = in.readInt();
            byte[] encryptedSectionKey = new byte[keyLength];
            in.readFully(encryptedSectionKey);

            int ivLength = in.readInt();
            byte[] iv = new byte[ivLength];
            in.readFully(iv);

            int cipherLength = in.readInt();
            byte[] ciphertext = new byte[cipherLength];
            in.readFully(ciphertext);

            PrivateKey privateKey = AsymmetricCryptoUtil.loadPrivateKey(
                    keystorePath,
                    keystorePassword,
                    userId
            );

            byte[] sectionKeyBytes =
                    AsymmetricCryptoUtil.decryptWithPrivateKey(encryptedSectionKey, privateKey);

            SecretKey sectionKey =
                    AsymmetricCryptoUtil.bytesToSecretKey(sectionKeyBytes);

            EncryptedPayload payload = new EncryptedPayload(iv, ciphertext);

            byte[] plaintextBytes = SymmetricCryptoUtil.decrypt(payload, sectionKey);
            String value = new String(plaintextBytes, StandardCharsets.UTF_8);

            report.append(timestamp)
                    .append(",")
                    .append(value)
                    .append(System.lineSeparator());
        }

        Files.createDirectories(Path.of("data", "reports"));

        Path reportPath = Path.of(
                "data",
                "reports",
                houseName + "_" + deviceId + ".csv"
        );

        Files.writeString(reportPath, report.toString());

        return "OK";
    }

    public void close() {
        try {
            if (in != null) {
                in.close();
            }
        } catch (IOException ignored) {
        }

        try {
            if (out != null) {
                out.close();
            }
        } catch (IOException ignored) {
        }

        try {
            if (socket != null) {
                socket.close();
            }
        } catch (IOException ignored) {
        }
    }
}