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
 * qits-3257 cleanup: the service serves and renews from its own store alone. The edges' old volume
 * is read once at start, only for what the own store lacks, and never replaces anything in it.
 */
@QuarkusTest
class OwnStoreTest {

  @Inject PublicCertificateStage stage;

  @Inject PublicCertificates certificates;

  @Inject PublicCertificateManager manager;

  @Inject EdgeVolumeAdoption adoption;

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

  private Path oldAccountKey() {
    return stage.importDir().resolve("acme/production/account.key");
  }

  @Test
  void withoutTheOldVolumeTheOwnStoreServesAndRenewsAlone() throws Exception {
    PublicCertificate own = stage.serve(pair(76));
    Files.createDirectories(ownAccountKey().getParent());
    Files.writeString(ownAccountKey(), accountKey());
    assertFalse(Files.exists(stage.importDir()), "no old volume");

    assertEquals(EdgeVolumeAdoption.Adopted.NOTHING, adoption.adopt());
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
  void anEmptyOldVolumeChangesNothing() throws Exception {
    PublicCertificate own = stage.serve(pair(76));
    Files.createDirectories(stage.importDir());
    assertEquals(EdgeVolumeAdoption.Adopted.NOTHING, adoption.adopt());
    assertEquals(own.serial(), certificates.current().orElseThrow().serial());
  }

  @Test
  void theAccountKeyOnlyInTheOldVolumeIsTakenOnce() throws Exception {
    String key = accountKey();
    Files.createDirectories(oldAccountKey().getParent());
    Files.writeString(oldAccountKey(), key);
    assertFalse(Files.exists(ownAccountKey()));
    assertTrue(report.report().startsWith("own store: NO production ACME account key"));

    assertTrue(adoption.adopt().accountKey());
    assertArrayEquals(Files.readAllBytes(oldAccountKey()), Files.readAllBytes(ownAccountKey()));
    assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(ownAccountKey())));
    assertFalse(adoption.adopt().accountKey(), "once");

    // The old volume goes: the own store keeps the key.
    PublicCertificateStage.delete(stage.importDir());
    assertTrue(report.report().startsWith("own store: the production ACME account key is present"));
  }

  @Test
  void theOwnAccountKeyIsNeverReplaced() throws Exception {
    String own = accountKey();
    Files.createDirectories(ownAccountKey().getParent());
    Files.writeString(ownAccountKey(), own);
    Files.createDirectories(oldAccountKey().getParent());
    Files.writeString(oldAccountKey(), accountKey());
    assertFalse(adoption.adopt().accountKey());
    assertEquals(own, Files.readString(ownAccountKey()));
  }

  @Test
  void aCertificateOnlyInTheOldVolumeIsTakenOnce_andNeverOverAOwnOneThatEndsLater() throws Exception {
    PublicPems.Pair old = pair(60);
    PublicPems.writeCurrent(stage.importDir(), old);
    assertEquals(old.serial(), adoption.adopt().certificate().orElseThrow());
    assertEquals(old.serial(), certificates.trusted().orElseThrow().serial());
    assertTrue(adoption.adopt().certificate().isEmpty(), "once");

    // The own store renews; the old volume's certificate ends earlier and stays out.
    PublicCertificate renewed = stage.serve(pair(85));
    assertTrue(adoption.adopt().certificate().isEmpty());
    assertEquals(renewed.serial(), certificates.current().orElseThrow().serial());
  }

  @Test
  void aPlaceholderInTheOldVolumeIsNeverTaken() throws Exception {
    PublicPems.writeCurrent(stage.importDir(), PublicPems.selfSigned(List.of("wohlben.eu")));
    assertTrue(adoption.adopt().certificate().isEmpty());
    assertTrue(certificates.trusted().isEmpty());
  }
}
