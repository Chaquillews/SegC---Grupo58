package common;

import java.io.ByteArrayInputStream;
import java.io.FileInputStream;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;

public final class CertificateUtils {
    
    private CertificateUtils() {
    }

    public static byte[] exportCertificateBytes(String keystorePath, String keystorePassword) throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");

        try(FileInputStream fis = new FileInputStream(keystorePath)) {
            keyStore.load(fis, keystorePassword.toCharArray());
        }

        String alias = keyStore.aliases().nextElement();
        Certificate certificate = keyStore.getCertificate(alias);

        if (certificate == null) {
            throw new IllegalStateException("Não foi encontrado certificado na keystore");
        }

        return certificate.getEncoded();
    }

    public static Certificate loadCertificate(String keystorePath, String keystorePassword, String alias) throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");

        try (FileInputStream fis = new FileInputStream(keystorePath)) {
            keyStore.load(fis, keystorePassword.toCharArray());
        }

        Certificate certificate = keyStore.getCertificate(alias);

        if (certificate == null) {
            throw new IllegalStateException("Não foi encontrado certificado para o alias: " + alias);
        }

        return certificate;
    }

    public static Certificate loadCertificateFromByte(byte[] certificateBytes) throws Exception {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");

        try(ByteArrayInputStream input =  new ByteArrayInputStream(certificateBytes)){
            return factory.generateCertificate(input);
        }
    }
}
