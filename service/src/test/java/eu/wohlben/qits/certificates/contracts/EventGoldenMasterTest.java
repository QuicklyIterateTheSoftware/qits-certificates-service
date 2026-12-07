package eu.wohlben.qits.certificates.contracts;

import com.fasterxml.jackson.databind.ObjectMapper;
import eu.wohlben.qits.certificates.events.CertificateExpiring;
import eu.wohlben.qits.certificates.events.CertificateIssued;
import eu.wohlben.qits.eventstream.QitsEvent;
import eu.wohlben.qits.eventstream.control.CanonicalJson;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/**
 * The payloads of the events qits-certificates publishes, as golden masters in {@code
 * docs/events/<signature>.json} (qits-3257 E1, qits-3258 E2): the canonical payload a consumer's
 * local DTO reads, ids and instants frozen. {@code -Dgolden.update=true} rewrites.
 *
 * <p>Not under {@code golden-masters/}: that folder is the provider API's artifact, and its
 * recording fails on any file no API interaction writes.
 */
class EventGoldenMasterTest {

  static final ObjectMapper JSON = new ObjectMapper();

  static final Instant AT = Instant.parse("2026-11-25T12:00:00Z");

  @Test
  void certificateIssued() throws Exception {
    check(
        new CertificateIssued(
            UUID.fromString("3f2b8a10-0000-4000-8000-000000000001"),
            "public",
            "4a1f0c3be2d95e7781c0aa3d2f6b91e0",
            "39e2c7d1a0b84f6e9d5c3b2a1f0e9d8c",
            List.of("wohlben.eu", "*.wohlben.eu", "*.qits.wohlben.eu", "*.acme.wohlben.eu"),
            List.of("*.acme.wohlben.eu"),
            List.of(),
            AT.minusSeconds(3600),
            AT.plusSeconds(90L * 86400),
            false,
            "IMPORTED",
            AT,
            false));
  }

  @Test
  void certificateExpiring() throws Exception {
    check(
        new CertificateExpiring(
            UUID.fromString("3f2b8a10-0000-4000-8000-000000000002"),
            "public",
            "application:qits-mirror",
            "39e2c7d1a0b84f6e9d5c3b2a1f0e9d8c",
            AT.plusSeconds(5L * 86400),
            "4a1f0c3be2d95e7781c0aa3d2f6b91e0",
            AT));
  }

  static void check(QitsEvent event) throws Exception {
    String payload = CanonicalJson.payload(event);
    Freezer freezer = new Freezer();
    String rendered = GoldenJson.render(freezer.freeze(JSON.readTree(payload)));
    Path golden =
        GoldenFiles.repositoryRoot().resolve("docs/events/" + event.signature() + ".json");
    GoldenFiles.compareOrWrite(golden, rendered);
  }
}
