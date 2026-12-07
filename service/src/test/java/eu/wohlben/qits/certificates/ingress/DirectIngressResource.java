package eu.wohlben.qits.certificates.ingress;

import eu.wohlben.qits.servicemock.idp.MockIdp;
import io.quarkus.test.common.QuarkusTestResourceLifecycleManager;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/**
 * What the deployer hands a {@code tls: wildcard} service: a certificate pair written before the
 * service starts, the two variables that name it, the name it serves, the domain and the service's
 * own idp client. It also starts the mock idp the gate checks against; there is no bypass. The
 * separate listener takes a free port instead of 443.
 */
public class DirectIngressResource implements QuarkusTestResourceLifecycleManager {

  private MockIdp idp;

  private TlsFiles files;

  @Override
  public Map<String, String> start() {
    idp = MockIdp.start();
    try {
      files = new TlsFiles(Files.createDirectories(Path.of("target", "direct-ingress-tls")));
      files.write(1);
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
    return Map.of(
        "QITS_TLS_CERT_FILE", files.cert.toString(),
        "QITS_TLS_KEY_FILE", files.key.toString(),
        "QITS_SERVED_HOSTS", DirectIngressProfile.HOST,
        "QITS_DOMAIN", DirectIngressProfile.DOMAIN,
        "QITS_RESOURCE_IDP_CLIENT_ID", "dev-qits-certificates",
        "QITS_RESOURCE_IDP_CLIENT_SECRET", "certificates-secret",
        "qits.ingress.idp.url", idp.baseUrl(),
        "qits.ingress.idp.issuer", idp.issuer(),
        "qits.ingress.tls.separate-port", "0");
  }

  @Override
  public void inject(TestInjector testInjector) {
    testInjector.injectIntoFields(idp, new TestInjector.MatchesType(MockIdp.class));
    testInjector.injectIntoFields(files, new TestInjector.MatchesType(TlsFiles.class));
  }

  @Override
  public void stop() {
    if (idp != null) {
      idp.close();
    }
  }
}
