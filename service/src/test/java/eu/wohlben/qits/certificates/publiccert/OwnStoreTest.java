package eu.wohlben.qits.certificates.publiccert;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.wohlben.qits.certificates.support.Ca;
import eu.wohlben.qits.certificates.support.PublicPems;
import eu.wohlben.qits.certificates.support.StubAcmeOrders;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.shredzone.acme4j.util.KeyPairUtils;

/**
 * qits-3257 cleanup: with no old edge volume, the service serves and renews from its own store
 * alone, and says at start what that store holds.
 */
@QuarkusTest
class OwnStoreTest {

  @Inject PublicCertificateStage stage;

  @Inject PublicCertificates certificates;

  @Inject PublicCertificateManager manager;

  @Inject OwnStoreReport report;

  @Inject StubAcmeOrders orders;

  @Inject Ca ca;

  @Inject eu.wohlben.qits.certificates.support.TestClock clock;

  @BeforeEach
  void empty() {
    ca.stage(Ca.ACTIVE);
    clock.reset();
    stage.empty();
  }

  private PublicPems.Pair pair(int daysLeft) {
    Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    return PublicPems.make(
        List.copyOf(manager.desiredNames()),
        now.minus(30, ChronoUnit.DAYS),
        now.plus(daysLeft, ChronoUnit.DAYS),
        false);
  }

  private static String accountKey() throws Exception {
    KeyPair keys = KeyPairUtils.createKeyPair(2048);
    StringWriter out = new StringWriter();
    KeyPairUtils.writeKeyPair(keys, out);
    return out.toString();
  }

  private Path ownAccountKey() {
    return certificates.account(AcmeSettings.Mode.PRODUCTION).resolve("account.key");
  }

  @Test
  void withoutTheOldVolumeTheOwnStoreServesAndRenewsAlone() throws Exception {
    PublicCertificate own = stage.serve(pair(76));
    Files.createDirectories(ownAccountKey().getParent());
    Files.writeString(ownAccountKey(), accountKey());
    assertEquals(own.serial(), certificates.current().orElseThrow().serial());
    String line = report.report();
    assertTrue(line.startsWith("own store: the production ACME account key is present (public key sha256 "), line);
    assertTrue(line.contains(own.serial()), line);
    assertFalse(line.contains("PRIVATE"), line);

    // The renewal decision is unchanged: current now, an order from the own account when due.
    assertEquals(PublicCertificateManager.Outcome.CURRENT, manager.reconcileSafely());
    PublicCertificate due = stage.serve(pair(20));
    assertEquals(PublicCertificateManager.Outcome.ORDERED, manager.reconcileSafely());
    assertEquals(ownAccountKey().getParent(), orders.placed().getLast().account());
    assertFalse(due.serial().equals(certificates.current().orElseThrow().serial()));
  }

  @Test
  void aMissingAccountKeyIsLoudButTheServiceStillServes() throws Exception {
    PublicCertificate own = stage.serve(pair(76));
    assertFalse(Files.exists(ownAccountKey()));
    String line = report.report();
    assertTrue(line.startsWith("own store: NO production ACME account key"), line);
    assertEquals(own.serial(), certificates.current().orElseThrow().serial());
  }
}
