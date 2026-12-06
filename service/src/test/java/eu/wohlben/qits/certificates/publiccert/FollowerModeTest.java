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
    List<String> infos = new java.util.concurrent.CopyOnWriteArrayList<>();
    java.util.logging.Handler capture =
        new java.util.logging.Handler() {
          @Override
          public void publish(java.util.logging.LogRecord record) {
            infos.add(
                record instanceof org.jboss.logmanager.ExtLogRecord ext
                    ? ext.getFormattedMessage()
                    : record.getMessage());
          }

          @Override
          public void flush() {}

          @Override
          public void close() {}
        };
    java.util.logging.Logger managerLog =
        java.util.logging.Logger.getLogger(PublicCertificateManager.class.getName());
    managerLog.addHandler(capture);
    try {
      assertEquals(PublicCertificateManager.Outcome.ORDERED, manager.reconcileSafely());
    } finally {
      managerLog.removeHandler(capture);
    }
    assertTrue(
        infos.stream()
            .anyMatch(
                l ->
                    l.startsWith("staging proof: installed a staging certificate for")
                        && l.contains(", ordered because: no certificate. It is never served.")),
        infos.toString());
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

  @Test
  void pastTheCapTheNewestProjectIsDroppedNeverAnOlderOneOrThePlatform() {
    // With one environment a project costs 2: 2 + 1 + 48 * 2 = 99 names, so 48 projects fit.
    List<String> logged = new java.util.concurrent.CopyOnWriteArrayList<>();
    java.util.logging.Handler capture =
        new java.util.logging.Handler() {
          @Override
          public void publish(java.util.logging.LogRecord record) {
            if (record.getLevel().intValue() >= java.util.logging.Level.SEVERE.intValue()) {
              logged.add(
                  record instanceof org.jboss.logmanager.ExtLogRecord ext
                      ? ext.getFormattedMessage()
                      : record.getMessage());
            }
          }

          @Override
          public void flush() {}

          @Override
          public void close() {}
        };
    java.util.logging.Logger logger =
        java.util.logging.Logger.getLogger(PublicCertificateManager.class.getName());
    logger.addHandler(capture);
    try {
      Instant at = now().minus(100, ChronoUnit.DAYS);
      // Old projects whose slugs sort AFTER the new one, created one per hour.
      for (int i = 0; i < 48; i++) {
        listener.onFrame(created(String.format("zz-%02d", i), true, at.plus(i, ChronoUnit.HOURS)));
      }
      assertEquals(99, manager.desiredNames().size());
      logged.clear();

      // A new project whose slug sorts first: it is the one left off.
      listener.onFrame(created("aaa-new", true, now()));
      Set<String> names = manager.desiredNames();
      assertTrue(names.contains("*.qits.wohlben.eu"), "the platform project stays");
      assertTrue(names.contains("*.zz-00.wohlben.eu") && names.contains("*.zz-47.wohlben.eu"));
      assertFalse(names.contains("*.aaa-new.wohlben.eu"));
      assertFalse(names.contains("*.dev.aaa-new.wohlben.eu"));
      assertTrue(
          logged.stream()
              .anyMatch(l -> l.contains("Dropped projects: aaa-new") && l.contains("*.dev.aaa-new.wohlben.eu")),
          "the ERROR names the dropped tiers: " + logged);
    } finally {
      logger.removeHandler(capture);
    }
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
