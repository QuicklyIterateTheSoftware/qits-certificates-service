package eu.wohlben.qits.certificates.ingress;

import io.quarkus.test.junit.QuarkusTestProfile;
import java.util.List;
import java.util.Map;

/**
 * A deployment with {@code tls: wildcard} on the domain {@code example.test}. The deployer's
 * variables come from {@link DirectIngressResource}, which Quarkus applies at run time only, so the
 * build behind this profile is the same build that runs behind the edge. The overrides only make
 * the tests fast; none of them turns direct ingress on.
 */
public class DirectIngressProfile implements QuarkusTestProfile {

  static final String DOMAIN = "example.test";

  /** The name the deployer hands over for {@code host: certificates}. */
  static final String HOST = "certificates.qits." + DOMAIN;

  /** The wire alias the deployer dials for the key, which no platform certificate carries. */
  static final String ALIAS = "dev-qits-certificates";

  @Override
  public Map<String, String> getConfigOverrides() {
    return Map.of(
        "qits.ingress.tls.reload-period", "1s",
        "qits.ingress.idp.retry-window", "1s");
  }

  @Override
  public List<TestResourceEntry> testResources() {
    return List.of(new TestResourceEntry(DirectIngressResource.class));
  }
}
