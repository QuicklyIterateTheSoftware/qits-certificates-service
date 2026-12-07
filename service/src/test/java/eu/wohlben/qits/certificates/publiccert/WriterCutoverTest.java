package eu.wohlben.qits.certificates.publiccert;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.wohlben.qits.certificates.acme.PemCertificateStore;
import eu.wohlben.qits.certificates.api.Roles;
import eu.wohlben.qits.certificates.support.Ca;
import eu.wohlben.qits.certificates.support.ContractCallers;
import eu.wohlben.qits.certificates.support.PublicPems;
import eu.wohlben.qits.certificates.support.StubAcmeOrders;
import eu.wohlben.qits.certificates.support.TestClock;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.Response;
import jakarta.inject.Inject;
import java.io.StringReader;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.shredzone.acme4j.util.KeyPairUtils;

/**
 * Cutover C2 (qits-3257): the switch to writer mode with the imported Let's Encrypt certificate
 * already held orders nothing; an order comes only inside the renewal window. A2 says writer, and
 * the edges' copy of this writer's own certificate on the volume is expected, not a second writer.
 */
@QuarkusTest
@TestProfile(WriterProfile.class)
class WriterCutoverTest {

  @Inject PublicCertificateStage stage;

  @Inject PublicCertificates certificates;

  @Inject PublicCertificateManager manager;

  @Inject StubAcmeOrders orders;

  @Inject EdgeImport importer;

  @Inject TestClock clock;

  @Inject Ca ca;

  @BeforeEach
  void empty() {
    ca.stage(Ca.ACTIVE);
    clock.reset();
    stage.empty();
  }

  /** As the follower left it: the imported certificate in the production store. */
  PublicCertificate imported(int daysLeft) throws Exception {
    Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    PublicPems.Pair pair =
        PublicPems.make(
            List.copyOf(manager.desiredNames()),
            now.minus(30, ChronoUnit.DAYS),
            now.plus(daysLeft, ChronoUnit.DAYS),
            false);
    new PemCertificateStore(certificates.store(AcmeSettings.Mode.PRODUCTION))
        .install(KeyPairUtils.readKeyPair(new StringReader(pair.keyPem())), pair.chainPem());
    certificates.reload(PublicSerials.Source.IMPORTED);
    return certificates.trusted().orElseThrow();
  }

  @Test
  void theSwitchWithAValidImportedCertificateOrdersNothing() throws Exception {
    PublicCertificate held = imported(76);
    assertEquals(certificates.store(AcmeSettings.Mode.PRODUCTION), certificates.servedStore());

    assertEquals(PublicCertificateManager.Outcome.CURRENT, manager.reconcileSafely());
    assertEquals(List.of(), orders.placed(), "no order at the switch");
    assertEquals(held.serial(), certificates.current().orElseThrow().serial());
  }

  @Test
  void insideTheRenewalWindowTheWriterOrdersFromProduction() throws Exception {
    PublicCertificate held = imported(20);

    assertEquals(PublicCertificateManager.Outcome.ORDERED, manager.reconcileSafely());
    assertEquals(1, orders.placed().size());
    assertEquals(AcmeSettings.Mode.PRODUCTION, orders.placed().get(0).mode());
    assertEquals(manager.desiredNames(), orders.placed().get(0).names());
    assertEquals(
        certificates.account(AcmeSettings.Mode.PRODUCTION), orders.placed().get(0).account());
    assertNotEquals(held.serial(), certificates.current().orElseThrow().serial());
  }

  @Test
  void theStatusTheEdgeAsksSaysWriter() throws Exception {
    imported(76);
    String sub = "dev-qits-edge-private";
    String bearer =
        ContractCallers.token(
            Map.of("sub", sub, "groups", List.of(Roles.SYSTEM, "clients/" + sub), "project", "*"),
            Roles.SYSTEM);
    Response status =
        given().header("Authorization", bearer).get("/certificates/api/public-certificate/status");
    assertEquals(200, status.statusCode(), status.asString());
    assertEquals("writer", status.jsonPath().getString("mode"));
    assertFalse(status.jsonPath().getBoolean("staging"));
  }

  @Test
  void theEdgesCopyOfThisWritersCertificateIsExpectedAndAnotherIsASecondWriter() throws Exception {
    PublicCertificate held = imported(76);
    Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    PublicPems.writeCurrent(
        stage.importDir(),
        PublicPems.make(held.names(), now.minus(60, ChronoUnit.DAYS), now.plus(30, ChronoUnit.DAYS), false));
    assertFalse(importer.watchOnce(), "the first look");

    // The writer renews; the edge copies the new certificate onto the volume.
    clock.set(held.notAfter().minus(10, ChronoUnit.DAYS));
    assertEquals(PublicCertificateManager.Outcome.ORDERED, manager.reconcileSafely());
    PublicCertificate renewed = certificates.trusted().orElseThrow();
    java.nio.file.Path served = certificates.servedStore().resolve("current");
    PublicPems.writeCurrent(
        stage.importDir(),
        new PublicPems.Pair(
            java.nio.file.Files.readString(served.resolve("lets-encrypt.crt")),
            java.nio.file.Files.readString(served.resolve("lets-encrypt.key")),
            renewed.serial(),
            renewed.chain()[0]));
    assertFalse(importer.watchOnce(), "this writer's own certificate coming back");
    assertFalse(importer.watchOnce(), "unchanged");
    assertEquals(renewed.serial(), certificates.current().orElseThrow().serial(), "no import");

    PublicPems.writeCurrent(
        stage.importDir(),
        PublicPems.make(held.names(), now.minus(1, ChronoUnit.DAYS), now.plus(89, ChronoUnit.DAYS), false));
    assertTrue(importer.watchOnce(), "a certificate this service does not serve");
    assertEquals(renewed.serial(), certificates.current().orElseThrow().serial(), "no import");
  }
}
