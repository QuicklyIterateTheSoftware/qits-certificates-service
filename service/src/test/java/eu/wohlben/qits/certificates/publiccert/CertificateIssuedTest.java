package eu.wohlben.qits.certificates.publiccert;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.wohlben.qits.certificates.events.CertificateIssued;
import eu.wohlben.qits.certificates.support.PublicPems;
import eu.wohlben.qits.certificates.support.RecordingEventBus;
import eu.wohlben.qits.eventstream.control.CanonicalJson;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** E1 (qits-3257): one CertificateIssued per new serial, through the bus, never with the key. */
@QuarkusTest
class CertificateIssuedTest {

  @Inject PublicCertificateStage stage;

  @Inject RecordingEventBus bus;

  @Inject PublicSerials serials;

  @Inject IssuedAnnouncer announcer;

  @Inject PublicCertificates certificates;

  @BeforeEach
  void empty() {
    stage.empty();
    bus.clear();
  }

  static PublicPems.Pair pair(List<String> names, int daysLeft) {
    Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    return PublicPems.make(
        names, now.minus(1, ChronoUnit.DAYS), now.plus(daysLeft, ChronoUnit.DAYS), false);
  }

  @Test
  void eachImportedSerialIsAnnouncedOnceWithItsNameChanges() throws Exception {
    PublicCertificate first = stage.serve(pair(List.of("wohlben.eu", "*.wohlben.eu"), 60));
    List<CertificateIssued> events = bus.published(CertificateIssued.class);
    assertEquals(1, events.size());
    CertificateIssued issued = events.get(0);
    assertEquals("public", issued.kind());
    assertEquals(first.serial(), issued.serial());
    assertEquals(first.chain()[0].getSerialNumber().toString(16), issued.serial(), "canonical");
    assertNull(issued.previousSerial());
    assertEquals(List.of("wohlben.eu", "*.wohlben.eu"), issued.addedNames());
    assertEquals(List.of(), issued.removedNames());
    assertEquals("IMPORTED", issued.source());
    assertTrue(serials.find(first.serial()).orElseThrow().announced());
    assertFalse(CanonicalJson.payload(issued).contains("PRIVATE KEY"));

    certificates.reload(PublicSerials.Source.IMPORTED);
    assertEquals(1, bus.published(CertificateIssued.class).size(), "the same serial again");

    PublicCertificate second =
        stage.serve(pair(List.of("wohlben.eu", "*.wohlben.eu", "*.acme.wohlben.eu"), 89));
    events = bus.published(CertificateIssued.class);
    assertEquals(2, events.size());
    assertEquals(second.serial(), events.get(1).serial());
    assertEquals(first.serial(), events.get(1).previousSerial());
    assertEquals(List.of("*.acme.wohlben.eu"), events.get(1).addedNames());
    assertEquals(List.of(), events.get(1).removedNames());
  }

  @Test
  void aSerialRecordedButNotAnnouncedIsAnnouncedAtTheNextStart() throws Exception {
    PublicPems.Pair pair = pair(List.of("wohlben.eu"), 60);
    PublicCertificate certificate = PublicCertificate.of(pair.chainPem(), pair.keyPem());
    assertTrue(serials.record(certificate, PublicSerials.Source.IMPORTED));
    assertEquals(0, bus.published(CertificateIssued.class).size());

    announcer.start(null);

    assertEquals(1, bus.published(CertificateIssued.class).size());
    assertTrue(serials.unannounced().isEmpty());
  }
}
