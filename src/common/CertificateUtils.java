package common;

import java.io.FileInputStream;
import java.security.KeyStore;
import java.security.cert.Certificate;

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
}
