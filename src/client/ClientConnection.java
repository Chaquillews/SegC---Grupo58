package client;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.FileOutputStream;
import java.io.IOException;

import javax.net.ssl.SSLSocket;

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

    public ClientConnection(String host, int port, String truststorePath, String truststorePassword, String keystorePath, String keystorePassword) {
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
        String response = in.readUTF();
        return response;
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

    public void close() {
        try {
            if (in != null) 
                in.close();
        } catch (IOException ignored) {
        }

        try {
            if (out != null) 
                out.close();
        } catch (IOException ignored) {
        }

        try {
            if (socket != null) 
                socket.close();
        } catch (IOException ignored) {
        }
    }
}
