package eu.wohlben.qits.certificates.stories.bootstrap;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;

import eu.wohlben.qits.certificates.ingress.TlsFiles;
import io.quarkus.test.junit.QuarkusIntegrationTest;
import io.quarkus.test.junit.TestProfile;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import org.junit.jupiter.api.Test;

/**
 * The packaged service started as the deployer starts it with {@code tls: wildcard} (qits-3258):
 * {@code QITS_TLS_CERT_FILE} and {@code QITS_TLS_KEY_FILE} name the leaf and its issuer as PEM and
 * a bare PKCS#8 key. 2026.1210.10952 failed exactly here on the live swarm; under {@code -Dnative}
 * this is the native image's start.
 */
@QuarkusIntegrationTest
@TestProfile(DeployerFilesStartIT.WithDeployerFiles.class)
public class DeployerFilesStartIT {

  static final String HOST = "certificates.qits.example.test";

  public static class WithDeployerFiles extends CertificatesBootstrapIT.PackagedWithMockIdp {

    @Override
    public Map<String, String> getConfigOverrides() {
      Map<String, String> overrides = new HashMap<>(super.getConfigOverrides());
      try {
        TlsFiles files = new TlsFiles(Files.createTempDirectory("qits-tls"));
        BigInteger serial = files.write(42);
        System.setProperty("qits.test.it.tls-serial", serial.toString());
        overrides.put("QITS_TLS_CERT_FILE", files.cert.toString());
        overrides.put("QITS_TLS_KEY_FILE", files.key.toString());
        overrides.put("QITS_SERVED_HOSTS", HOST);
        overrides.put("QITS_DOMAIN", "example.test");
        overrides.put("qits.ingress.tls.separate-port", String.valueOf(port()));
      } catch (Exception e) {
        throw new IllegalStateException(e);
      }
      return overrides;
    }

    private static synchronized int port() {
      String recorded = System.getProperty("qits.test.it.tls-port");
      if (recorded == null) {
        try (ServerSocket free = new ServerSocket(0)) {
          recorded = String.valueOf(free.getLocalPort());
        } catch (IOException e) {
          throw new UncheckedIOException(e);
        }
        System.setProperty("qits.test.it.tls-port", recorded);
      }
      return Integer.parseInt(recorded);
    }
  }

  @Test
  void itStartsOnTheDeployersFilesAndServesThemOn443() throws Exception {
    given().get("/certificates/q/health/live").then().statusCode(200);
    int port = Integer.parseInt(System.getProperty("qits.test.it.tls-port"));
    SSLContext context = SSLContext.getInstance("TLS");
    context.init(null, new TrustManager[] {new AnyServer()}, null);
    try (SSLSocket socket =
        (SSLSocket)
            context.getSocketFactory().createSocket(InetAddress.getLoopbackAddress(), port)) {
      SSLParameters parameters = socket.getSSLParameters();
      parameters.setServerNames(List.of(new SNIHostName(HOST)));
      socket.setSSLParameters(parameters);
      socket.startHandshake();
      assertEquals(
          new BigInteger(System.getProperty("qits.test.it.tls-serial")),
          ((X509Certificate) socket.getSession().getPeerCertificates()[0]).getSerialNumber());
    }
  }

  /** The test reads the certificate the server presents; it does not judge it. */
  private static final class AnyServer implements X509TrustManager {
    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType) {}

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType) {}

    @Override
    public X509Certificate[] getAcceptedIssuers() {
      return new X509Certificate[0];
    }
  }
}
