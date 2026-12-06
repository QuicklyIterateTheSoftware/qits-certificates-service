package eu.wohlben.qits.certificates.support;

import static io.restassured.RestAssured.given;

import io.restassured.specification.RequestSpecification;
import java.security.cert.X509Certificate;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import org.eclipse.microprofile.config.ConfigProvider;

/** The suite's way onto the 8443 TLS listener (qits-3257), on the free port the suite took. */
public final class KeyListener {

  private KeyListener() {}

  /** The TLS port the running suite listens on. */
  public static int port() {
    return ConfigProvider.getConfig().getValue("quarkus.http.test-ssl-port", Integer.class);
  }

  /** A request onto the TLS listener; the chain is checked by {@link #serverChain()} instead. */
  public static RequestSpecification https() {
    return given().baseUri("https://localhost").port(port()).relaxedHTTPSValidation();
  }

  /** The chain the TLS listener presents. */
  public static X509Certificate[] serverChain() throws Exception {
    SSLContext context = SSLContext.getInstance("TLS");
    context.init(
        null,
        new TrustManager[] {
          new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String type) {}

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String type) {}

            @Override
            public X509Certificate[] getAcceptedIssuers() {
              return new X509Certificate[0];
            }
          }
        },
        null);
    try (SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket("localhost", port())) {
      socket.startHandshake();
      return java.util.Arrays.stream(socket.getSession().getPeerCertificates())
          .map(X509Certificate.class::cast)
          .toArray(X509Certificate[]::new);
    }
  }
}
