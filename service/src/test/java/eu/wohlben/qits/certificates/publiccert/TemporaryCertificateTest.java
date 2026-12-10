package eu.wohlben.qits.certificates.publiccert;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.wohlben.qits.certificates.api.Roles;
import eu.wohlben.qits.certificates.control.Anchors;
import eu.wohlben.qits.certificates.events.CertificateExpiring;
import eu.wohlben.qits.certificates.events.CertificateIssued;
import eu.wohlben.qits.certificates.support.Ca;
import eu.wohlben.qits.certificates.support.ContractCallers;
import eu.wohlben.qits.certificates.support.KeyListener;
import eu.wohlben.qits.certificates.support.PublicPems;
import eu.wohlben.qits.certificates.support.RecordingEventBus;
import eu.wohlben.qits.certificates.support.TestClock;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import jakarta.inject.Inject;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The temporary public certificate (qits-3257, owner design 2026-12-07): served while no Let's
 * Encrypt certificate is held, signed by the platform CA, never stored or counted as the Let's
 * Encrypt one, made again before it expires, and replaced, logged and announced at the swap.
 */
@QuarkusTest
class TemporaryCertificateTest {

  static final String A1 = "/certificates/api/public-certificate";

  @Inject PublicCertificateStage stage;

  @Inject PublicCertificates certificates;

  @Inject TemporaryCertificate temporary;

  @Inject PublicCertificateManager manager;

  @Inject EdgeVolumeAdoption adoption;

  @Inject PublicSerials serials;

  @Inject Holders holders;

  @Inject ExpiringHolders expiring;

  @Inject RecordingEventBus bus;

  @Inject TestClock clock;

  @Inject Ca ca;

  @Inject Anchors anchors;

  @BeforeEach
  void empty() {
    ca.stage(Ca.ACTIVE);
    stage.empty();
    bus.clear();
  }

  static String service(String application) {
    String sub = "dev-" + application;
    return ContractCallers.token(
        Map.of("sub", sub, "groups", List.of(Roles.SYSTEM, "clients/" + sub), "project", "*"),
        Roles.SYSTEM);
  }

  static Response a1(String application) {
    return KeyListener.https().header("Authorization", service(application)).get(A1);
  }

  static X509Certificate leaf(String pem) throws Exception {
    return (X509Certificate)
        CertificateFactory.getInstance("X.509")
            .generateCertificate(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));
  }

  @Test
  void withNoneHeldA1ServesTheTemporaryCertificateForTheDesiredNames() throws Exception {
    Response answer = a1("qits-mirror");

    assertEquals(200, answer.statusCode(), answer.asString());
    assertTrue(answer.jsonPath().getBoolean("temporary"));
    assertFalse(answer.jsonPath().getBoolean("staging"));
    assertEquals("public", answer.jsonPath().getString("kind"));
    String issuer = answer.jsonPath().getString("issuer");
    assertTrue(issuer.contains("CN=qits platform CA "), issuer);
    Set<String> desired = manager.desiredNames();
    assertEquals(desired, Set.copyOf(answer.jsonPath().getList("names", String.class)));
    assertTrue(desired.contains("*.qits.wohlben.eu"), desired.toString());

    // Signed by the ACTIVE anchor, the one every platform service already trusts.
    X509Certificate served = leaf(answer.jsonPath().getString("certificate"));
    served.verify(anchors.signer().orElseThrow().anchor().certificate().getPublicKey());
    assertEquals(answer.jsonPath().getString("serial"), served.getSerialNumber().toString(16));

    // Its own store; never the Let's Encrypt one; never "current" for the renewal decision.
    assertTrue(Files.isDirectory(certificates.temporaryStore().resolve("current")));
    assertFalse(Files.exists(certificates.servedStore().resolve("current")));
    assertTrue(certificates.trusted().isEmpty());
    assertEquals(
        Optional.of("no certificate"),
        manager.dueReason(certificates.trusted(), desired, AcmeSettings.Mode.PRODUCTION));

    // Announced, marked temporary.
    List<CertificateIssued> issued = bus.published(CertificateIssued.class);
    assertEquals(1, issued.size());
    assertTrue(issued.get(0).temporary());
    assertEquals(answer.jsonPath().getString("serial"), issued.get(0).serial());
    assertTrue(serials.find(issued.get(0).serial()).orElseThrow().temporary());

    // The same one again while it is young.
    assertEquals(answer.jsonPath().getString("serial"), a1("qits-egress").jsonPath().getString("serial"));
    assertEquals(1, bus.published(CertificateIssued.class).size());
  }

  @Test
  void theStatusSaysItIsTemporary() {
    a1("qits-mirror");
    Response status =
        io.restassured.RestAssured.given()
            .header("Authorization", service("qits-mirror"))
            .get(A1 + "/status");
    assertEquals(200, status.statusCode(), status.asString());
    assertTrue(status.jsonPath().getBoolean("temporary"));
    assertEquals("writer", status.jsonPath().getString("mode"));
  }

  @Test
  void itIsMadeAgainBeforeItExpiresAndWhenANameIsMissing() throws Exception {
    PublicCertificate first = temporary.ensure().orElseThrow();
    assertTrue(first.temporary());
    Instant renewAt = TemporaryCertificate.renewAt(first);
    assertTrue(renewAt.isBefore(first.notAfter()));

    clock.set(renewAt.minusSeconds(60));
    assertEquals(first.serial(), temporary.ensure().orElseThrow().serial(), "not yet due");

    clock.set(renewAt.plusSeconds(1));
    PublicCertificate second = temporary.ensure().orElseThrow();
    assertNotEquals(first.serial(), second.serial());
    assertTrue(second.notAfter().isAfter(first.notAfter()));

    // A holder of the first is told at once, not seven days before its notAfter.
    holders.record("application:qits-mirror", first.serial());
    List<CertificateExpiring> told = expiring.pass();
    assertEquals(1, told.size());
    assertEquals(second.serial(), told.get(0).currentSerial());
  }

  @Test
  void anImportReplacesItAndTheSwapIsAnnouncedToItsHolders() throws Exception {
    Response before = a1("qits-mirror");
    String temporarySerial = before.jsonPath().getString("serial");
    List<String> names = before.jsonPath().getList("names", String.class);
    bus.clear();

    // The Let's Encrypt certificate for the same names arrives; it expires before the temporary
    // one would, and still wins.
    Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    PublicPems.Pair real =
        PublicPems.make(names, now.minus(1, ChronoUnit.DAYS), now.plus(5, ChronoUnit.DAYS), false);
    List<String> logged = new java.util.concurrent.CopyOnWriteArrayList<>();
    java.util.logging.Handler handler = capture(logged);
    try {
      stage.serve(real);
    } finally {
      java.util.logging.Logger.getLogger(PublicCertificates.class.getName()).removeHandler(handler);
    }

    Response after = a1("qits-egress");
    assertEquals(real.serial(), after.jsonPath().getString("serial"));
    assertFalse(after.jsonPath().getBoolean("temporary"));
    assertEquals(real.serial(), certificates.trusted().orElseThrow().serial());
    assertTrue(
        logged.stream().anyMatch(l -> l.contains("temporary certificate " + temporarySerial)
            && l.contains("replaced")),
        logged.toString());

    // E1: not temporary, and no previous serial, because the temporary one is skipped. A holder
    // of the temporary certificate therefore compares with no names and takes it.
    List<CertificateIssued> issued = bus.published(CertificateIssued.class);
    assertEquals(1, issued.size());
    assertFalse(issued.get(0).temporary());
    assertNull(issued.get(0).previousSerial());
    assertEquals(names, issued.get(0).addedNames());

    // E2 at the swap, for qits-mirror, which still holds the temporary serial.
    List<CertificateExpiring> told = bus.published(CertificateExpiring.class);
    assertEquals(1, told.size(), told.toString());
    assertEquals("application:qits-mirror", told.get(0).holder());
    assertEquals(temporarySerial, told.get(0).serial());
    assertEquals(real.serial(), told.get(0).currentSerial());

    // Never served again while a trusted one is held.
    temporary.ensure();
    assertEquals(real.serial(), certificates.current().orElseThrow().serial());
  }

  @Test
  void theEdgesPlaceholderAndAPlatformCaCertificateAreNeverImported() throws Exception {
    PublicCertificate temp = temporary.ensure().orElseThrow();
    assertTrue(temp.temporary());
    assertEquals(
        "it is signed by the platform CA, not by Let's Encrypt",
        EdgeVolumeAdoption.notAdoptable(temp));

    PublicPems.Pair placeholder = PublicPems.selfSigned(List.of("wohlben.eu", "*.wohlben.eu"));
    PublicPems.writeCurrent(stage.importDir(), placeholder);
    assertTrue(adoption.adopt().certificate().isEmpty());
    assertEquals(temp.serial(), certificates.current().orElseThrow().serial());
    assertTrue(certificates.trusted().isEmpty());
  }

  @Test
  void anAdoptedCertificateIsServedAndTheStartMakesNoTemporaryOne() throws Exception {
    Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    PublicPems.Pair real =
        PublicPems.make(
            List.copyOf(manager.desiredNames()),
            now.minus(1, ChronoUnit.DAYS),
            now.plus(60, ChronoUnit.DAYS),
            false);
    PublicPems.writeCurrent(stage.importDir(), real);

    adoption.adopt();
    temporary.firstStart();

    assertEquals(real.serial(), certificates.current().orElseThrow().serial());
    assertTrue(certificates.temporary().isEmpty());
    assertFalse(Files.exists(certificates.temporaryStore()));
    assertTrue(bus.published(CertificateIssued.class).stream().noneMatch(CertificateIssued::temporary));
  }

  @Test
  void atStartupWithNothingToImportTheTemporaryOneIsMade() {
    temporary.firstStart();
    assertTrue(certificates.current().orElseThrow().temporary());
  }

  @Test
  void withNoActiveAnchorNoneCanBeMadeAndA1Answers503() {
    ca.stage();
    Response answer = a1("qits-mirror");
    assertEquals(503, answer.statusCode(), answer.asString());
    assertEquals("no certificate yet", answer.jsonPath().getString("error"));
    assertTrue(certificates.current().isEmpty());
  }

  @Test
  void theValidityIsTheSettingCappedByTheAnchor() throws Exception {
    PublicCertificate made = temporary.ensure().orElseThrow();
    Duration life = Duration.between(made.notBefore(), made.notAfter());
    // P14D plus the backdate of the leaves.
    assertTrue(life.compareTo(Duration.ofDays(14)) >= 0, life.toString());
    assertTrue(life.compareTo(Duration.ofDays(15)) < 0, life.toString());
  }

  static java.util.logging.Handler capture(List<String> into) {
    java.util.logging.Handler handler =
        new java.util.logging.Handler() {
          @Override
          public void publish(java.util.logging.LogRecord record) {
            into.add(
                record instanceof org.jboss.logmanager.ExtLogRecord ext
                    ? ext.getFormattedMessage()
                    : record.getMessage());
          }

          @Override
          public void flush() {}

          @Override
          public void close() {}
        };
    java.util.logging.Logger.getLogger(PublicCertificates.class.getName()).addHandler(handler);
    return handler;
  }
}
