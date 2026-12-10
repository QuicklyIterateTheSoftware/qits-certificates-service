package eu.wohlben.qits.certificates.stories.bootstrap;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;

import eu.wohlben.qits.certificates.support.PublicPems;
import eu.wohlben.qits.servicemock.idp.MockIdp;
import io.quarkus.test.junit.QuarkusIntegrationTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.Response;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Security;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Test;
import org.shredzone.acme4j.util.KeyPairUtils;

/**
 * The packaged service started as after qits-3257's cleanup: the own store holds the Let's Encrypt
 * certificate and the production ACME account key, and the edges' old volume does not exist (its
 * mount is dropped). It serves the own store's certificate, as the only writer. Under {@code
 * -Dnative} this is the native image's start.
 */
@QuarkusIntegrationTest
@TestProfile(OwnStoreStartIT.WithOwnStore.class)
public class OwnStoreStartIT {

  public static class WithOwnStore extends CertificatesBootstrapIT.PackagedWithMockIdp {

    @Override
    public Map<String, String> getConfigOverrides() {
      Map<String, String> overrides = new HashMap<>(super.getConfigOverrides());
      try {
        seed(Path.of(overrides.get("qits.certificates.acme.public-dir")));
      } catch (Exception e) {
        throw new IllegalStateException(e);
      }
      return overrides;
    }

    /** The own store as a writer leaves it. */
    private static void seed(Path publicDir) throws Exception {
      if (Security.getProvider("BC") == null) {
        Security.addProvider(new BouncyCastleProvider());
      }
      Instant now = Instant.now();
      PublicPems.Pair pair =
          PublicPems.make(
              List.of("wohlben.eu", "*.wohlben.eu", "*.qits.wohlben.eu"),
              now.minus(Duration.ofDays(10)),
              now.plus(Duration.ofDays(70)),
              false);
      PublicPems.writeCurrent(publicDir.resolve("production"), pair);
      Path account = publicDir.resolve("acme/production/account.key");
      Files.createDirectories(account.getParent());
      StringWriter key = new StringWriter();
      KeyPairUtils.writeKeyPair(KeyPairUtils.createKeyPair(2048), key);
      Files.writeString(account, key.toString());
      System.setProperty("qits.test.it.own-serial", pair.serial());
    }
  }

  @Test
  void theOwnStoreAloneServesThePublicCertificate() {
    String bearer =
        "Bearer "
            + MockIdp.attach()
                .token()
                .subject("dev-qits-mirror")
                .audience("qits-platform")
                .groups("qits:system")
                .mint();
    Response status =
        given().header("Authorization", bearer).get("/certificates/api/public-certificate/status");
    assertEquals(200, status.statusCode(), status.asString());
    assertEquals(System.getProperty("qits.test.it.own-serial"), status.jsonPath().getString("serial"));
    assertEquals("writer", status.jsonPath().getString("mode"));
    assertEquals(false, status.jsonPath().getBoolean("temporary"));
  }
}
