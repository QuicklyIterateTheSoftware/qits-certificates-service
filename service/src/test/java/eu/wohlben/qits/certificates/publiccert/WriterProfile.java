package eu.wohlben.qits.certificates.publiccert;

import io.quarkus.test.junit.QuarkusTestProfile;
import java.util.Map;

/** Cutover C2 as the operator sets it: both settings together. */
public class WriterProfile implements QuarkusTestProfile {

  @Override
  public Map<String, String> getConfigOverrides() {
    return Map.of(
        "qits.certificates.acme.writer", "true",
        "qits.certificates.acme.mode", "production");
  }
}
