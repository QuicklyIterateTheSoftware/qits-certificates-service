package eu.wohlben.qits.certificates.publiccert;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.wohlben.qits.certificates.support.PublicPems;
import eu.wohlben.qits.certificates.support.StubAcmeOrders;
import eu.wohlben.qits.eventstream.control.EventFrame;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Follower mode (qits-3257 F1.1): the service imports what the edges hold, serves exactly that,
 * orders nothing in production, and proves the order path once per change of names against the
 * STAGING directory. ACME is {@link StubAcmeOrders}.
 */
@QuarkusTest
class FollowerModeTest {

  static final List<String> PLATFORM_NAMES =
      List.of("wohlben.eu", "*.wohlben.eu", "*.qits.wohlben.eu");

  @Inject PublicCertificateStage stage;

  @Inject AcmeSettings settings;

  @Inject EdgeImport importer;

  @Inject PublicCertificates certificates;

  @Inject PublicSerials serials;

  @Inject PublicCertificateManager manager;

  @Inject ProjectLifecycleListener listener;

  @Inject StubAcmeOrders orders;

  @BeforeEach
  void empty() {
    stage.empty();
  }

  static Instant now() {
    return Instant.now().truncatedTo(ChronoUnit.SECONDS);
  }

  @Test
  void theDefaultsAreFollowerModeWithStagingAsTheWritersDirectory() {
    assertFalse(settings.writer(), "the service ships as a follower");
    assertEquals(AcmeSettings.Mode.STAGING, settings.mode(), "writer=true alone stays on staging");
    assertThrows(
        IllegalStateException.class,
        () -> LetsEncryptOrders.directory(AcmeSettings.Mode.PRODUCTION, false),
        "production is refused to a follower");
    assertEquals(LetsEncryptOrders.STAGING, LetsEncryptOrders.directory(AcmeSettings.Mode.STAGING, false));
  }

  @Test
  void theEdgesCertificateAndAccountKeyAreImportedAndServed() throws Exception {
    PublicPems.Pair first = PublicPems.make(PLATFORM_NAMES, now().minus(1, ChronoUnit.DAYS), now().plus(60, ChronoUnit.DAYS), false);
    PublicPems.writeCurrent(stage.importDir(), first);
    Path account = stage.importDir().resolve("acme/production/account.key");
    Files.createDirectories(account.getParent());
    Files.writeString(account, "the edges' account key", StandardCharsets.US_ASCII);

    assertTrue(importer.importOnce());
    assertEquals(first.serial(), certificates.current().orElseThrow().serial());
    assertEquals(
        "the edges' account key",
        Files.readString(stage.publicDir().resolve("acme/production/account.key")));
    assertEquals(PublicSerials.Source.IMPORTED, serials.find(first.serial()).orElseThrow().source());
    assertFalse(importer.importOnce(), "the same serial is not imported twice");

    // The edges renew: the new serial is imported and served.
    PublicPems.Pair second = PublicPems.make(PLATFORM_NAMES, now(), now().plus(90, ChronoUnit.DAYS), false);
    PublicPems.writeCurrent(stage.importDir(), second);
    assertTrue(importer.importOnce());
    assertEquals(second.serial(), certificates.current().orElseThrow().serial());
    assertEquals(first.serial(), serials.previous(second.serial()).orElseThrow().serial());

    // An older one is not taken back.
    PublicPems.writeCurrent(stage.importDir(), first);
    assertFalse(importer.importOnce());
    assertEquals(second.serial(), certificates.current().orElseThrow().serial());
    assertTrue(orders.placed().isEmpty(), "an import orders nothing");
  }

  @Test
  void aFollowerNeverOrdersInProductionAndProvesTheNamesOnceOnStaging() throws Exception {
    PublicPems.writeCurrent(
        stage.importDir(),
        PublicPems.make(PLATFORM_NAMES, now(), now().plus(80, ChronoUnit.DAYS), false));
    importer.importOnce();

    assertEquals(Set.copyOf(PLATFORM_NAMES), manager.desiredNames());
    assertEquals(PublicCertificateManager.Outcome.ORDERED, manager.reconcileSafely());
    assertEquals(1, orders.placed().size());
    StubAcmeOrders.Placed proof = orders.placed().get(0);
    assertEquals(AcmeSettings.Mode.STAGING, proof.mode());
    assertEquals(Set.copyOf(PLATFORM_NAMES), proof.names());
    assertEquals(stage.publicDir().resolve("staging"), proof.store());
    assertEquals(stage.publicDir().resolve("acme/staging"), proof.account());
    assertTrue(
        certificates.current().orElseThrow().names().containsAll(PLATFORM_NAMES)
            && !certificates.current().orElseThrow().staging(),
        "the staging certificate is never served");

    // Nothing changed: no second order.
    assertEquals(PublicCertificateManager.Outcome.CURRENT, manager.reconcileSafely());
    assertEquals(1, orders.placed().size());

    // A project is created: one more staging proof, still never production.
    listener.onFrame(created("acme", true, now()));
    assertTrue(manager.desiredNames().contains("*.acme.wohlben.eu"));
    assertTrue(manager.desiredNames().contains("*.dev.acme.wohlben.eu"));
    assertEquals(PublicCertificateManager.Outcome.ORDERED, manager.reconcileSafely());
    assertEquals(2, orders.placed().size());
    assertTrue(
        orders.placed().stream().allMatch(p -> p.mode() == AcmeSettings.Mode.STAGING),
        "a follower orders only from staging: " + orders.placed());
  }

  @Test
  void theFollowerSaysWhetherAWriterWouldOrder() throws Exception {
    // No certificate at all yet.
    PublicCertificateManager.Outcome none = manager.reconcileSafely();
    assertEquals(PublicCertificateManager.Outcome.ORDERED, none, "the staging proof still runs");
    assertTrue(
        manager.dueReason(certificates.current(), manager.desiredNames(), AcmeSettings.Mode.PRODUCTION).isPresent());

    PublicPems.writeCurrent(
        stage.importDir(),
        PublicPems.make(PLATFORM_NAMES, now(), now().plus(80, ChronoUnit.DAYS), false));
    importer.importOnce();
    assertTrue(
        manager.dueReason(certificates.current(), manager.desiredNames(), AcmeSettings.Mode.PRODUCTION).isEmpty(),
        "would order: no");
  }

  @Test
  void projectFramesMoveTheNamesAndAnOlderFrameIsIgnored() {
    Instant at = now();
    listener.onFrame(created("acme", false, at));
    assertTrue(manager.desiredNames().contains("*.acme.wohlben.eu"));
    assertFalse(manager.desiredNames().contains("*.dev.acme.wohlben.eu"));

    listener.onFrame(frame("ProjectDeleted", "{\"projectId\":\"p-acme\",\"slug\":\"acme\"}", at.plusSeconds(10)));
    assertFalse(manager.desiredNames().contains("*.acme.wohlben.eu"));

    // A create older than the delete does not bring it back.
    listener.onFrame(created("acme", false, at.plusSeconds(5)));
    assertFalse(manager.desiredNames().contains("*.acme.wohlben.eu"));

    // A slug that is no DNS label is settled without effect.
    listener.onFrame(frame("ProjectCreated", "{\"projectId\":\"x\",\"slug\":\"not a label\"}", at));
    assertEquals(Set.copyOf(PLATFORM_NAMES), manager.desiredNames());
  }

  static EventFrame created(String slug, boolean environments, Instant at) {
    return frame(
        "ProjectCreated",
        "{\"projectId\":\"p-" + slug + "\",\"slug\":\"" + slug + "\",\"supportsEnvironments\":" + environments + "}",
        at);
  }

  static EventFrame frame(String name, String payload, Instant at) {
    return new EventFrame(
        eu.wohlben.qits.id.Ids.newId().toString(), name, at, payload, null, null, "dev");
  }
}
