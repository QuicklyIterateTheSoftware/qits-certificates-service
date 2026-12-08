package eu.wohlben.qits.certificates.publiccert;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.wohlben.qits.certificates.events.CertificateExpiring;
import eu.wohlben.qits.certificates.support.PublicPems;
import eu.wohlben.qits.certificates.support.RecordingEventBus;
import eu.wohlben.qits.certificates.support.TestClock;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import org.jboss.logmanager.ExtLogRecord;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** E2 (qits-3258): the daily CertificateExpiring per lagging holder, with the clock pinned. */
@QuarkusTest
class ExpiringHoldersTest {

  static final List<String> NAMES = List.of("wohlben.eu", "*.wohlben.eu");

  @Inject PublicCertificateStage stage;

  @Inject ExpiringHolders expiring;

  @Inject Holders holders;

  @Inject RecordingEventBus bus;

  @Inject TestClock clock;

  Instant base;

  @BeforeEach
  void empty() {
    base = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    clock.set(base);
    stage.empty();
    bus.clear();
  }

  @AfterEach
  void unpin() {
    clock.reset();
  }

  PublicCertificate serve(int daysLeft) {
    return stage.serve(
        PublicPems.make(NAMES, base.minus(30, ChronoUnit.DAYS), base.plus(daysLeft, ChronoUnit.DAYS), false));
  }

  @Test
  void aHolderOnAnOldSerialIsWarnedDailyUntilItFetchesTheNewOne() {
    PublicCertificate old = serve(10);
    holders.record("application:qits-mirror", old.serial());
    holders.record("application:qits-edge", old.serial());
    PublicCertificate current = serve(90);
    holders.record("application:qits-edge", current.serial());

    assertEquals(List.of(), expiring.pass(), "ten days left: not yet");

    clock.set(base.plus(Duration.ofDays(4)));
    List<CertificateExpiring> first = expiring.pass();
    assertEquals(1, first.size());
    CertificateExpiring event = first.get(0);
    assertEquals("public", event.kind());
    assertEquals("application:qits-mirror", event.holder());
    assertEquals(old.serial(), event.serial());
    assertEquals(old.chain()[0].getSerialNumber().toString(16), event.serial(), "canonical");
    assertEquals(old.notAfter(), event.notAfter());
    assertEquals(current.serial(), event.currentSerial());
    assertEquals(first, bus.published(CertificateExpiring.class));

    clock.set(base.plus(Duration.ofDays(5)));
    assertEquals(1, expiring.pass().size(), "again the next day");

    holders.record("application:qits-mirror", current.serial());
    clock.set(base.plus(Duration.ofDays(6)));
    assertEquals(List.of(), expiring.pass(), "it fetched the current serial");
  }

  @Test
  void aHolderServedTheNewSerialIsWarnedAboutTheOldUntilItAcknowledges() {
    PublicCertificate old = serve(10);
    holders.served("application:qits-deployments", old.serial());
    holders.served("application:qits-mirror", old.serial());
    PublicCertificate current = serve(90);
    // Both were served the new one; neither acknowledged it with a 304.
    holders.served("application:qits-deployments", current.serial());
    holders.served("application:qits-mirror", current.serial());

    clock.set(base.plus(Duration.ofDays(4)));
    assertEquals(
        List.of("application:qits-deployments", "application:qits-mirror"),
        expiring.pass().stream().map(CertificateExpiring::holder).toList());

    holders.record("application:qits-mirror", current.serial());
    clock.set(base.plus(Duration.ofDays(5)));
    assertEquals(
        List.of("application:qits-deployments"),
        expiring.pass().stream().map(CertificateExpiring::holder).toList(),
        "the deployer never acknowledges, so its services on the old serial still hear of it");
  }

  @Test
  void anExpiredSerialIsNoLongerWarned() {
    PublicCertificate old = serve(10);
    holders.record("application:qits-mirror", old.serial());
    serve(90);
    clock.set(base.plus(Duration.ofDays(11)));
    assertEquals(List.of(), expiring.pass());
  }

  @Test
  void aCurrentCertificateWithinSevenDaysIsAnError() {
    List<String> errors = new CopyOnWriteArrayList<>();
    Handler capture =
        new Handler() {
          @Override
          public void publish(LogRecord record) {
            if (record.getLevel().intValue() >= Level.SEVERE.intValue()) {
              errors.add(record instanceof ExtLogRecord ext ? ext.getFormattedMessage() : record.getMessage());
            }
          }

          @Override
          public void flush() {}

          @Override
          public void close() {}
        };
    Logger logger = Logger.getLogger(ExpiringHolders.class.getName());
    logger.addHandler(capture);
    try {
      serve(30);
      expiring.pass();
      assertEquals(List.of(), errors);
      clock.set(base.plus(Duration.ofDays(24)));
      expiring.pass();
      assertEquals(1, errors.size());
      assertTrue(errors.get(0).contains("no newer serial exists"), errors.get(0));
    } finally {
      logger.removeHandler(capture);
    }
  }
}
