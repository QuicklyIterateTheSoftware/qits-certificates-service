package eu.wohlben.qits.certificates.api;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.wohlben.qits.certificates.control.Anchors;
import eu.wohlben.qits.certificates.publiccert.PublicCertificate;
import eu.wohlben.qits.certificates.publiccert.PublicCertificateStage;
import eu.wohlben.qits.certificates.support.AuditLines;
import eu.wohlben.qits.certificates.support.Ca;
import eu.wohlben.qits.certificates.support.ContractCallers;
import eu.wohlben.qits.certificates.support.KeyListener;
import eu.wohlben.qits.certificates.support.PublicPems;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import jakarta.inject.Inject;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * A1 and A2 (qits-3257): the certificate with its key on the 8443 listener only, to an
 * application's qits:system bearer; the status everywhere, without the key.
 */
@QuarkusTest
class PublicCertificateResourceTest {

  static final String A1 = "/certificates/api/public-certificate";
  static final String A2 = "/certificates/api/public-certificate/status";

  static final List<String> NAMES = List.of("wohlben.eu", "*.wohlben.eu", "*.qits.wohlben.eu");

  @Inject PublicCertificateStage stage;

  @Inject Ca ca;

  @Inject Anchors anchors;

  @Inject eu.wohlben.qits.certificates.tls.OwnServerCertificate own;

  AuditLines audit;

  @BeforeEach
  void empty() {
    ca.stage(Ca.ACTIVE);
    stage.empty();
    audit = AuditLines.listen();
  }

  @AfterEach
  void stop() {
    audit.close();
  }

  static String service(String application) {
    String sub = "dev-" + application;
    return ContractCallers.token(
        Map.of("sub", sub, "groups", List.of(Roles.SYSTEM, "clients/" + sub), "project", "*"),
        Roles.SYSTEM);
  }

  static String agent() {
    return ContractCallers.token(
        Map.of(
            "sub", "6fe232fc-0000-4000-8000-000000000001",
            "groups", List.of(Roles.SYSTEM, "agents/6fe232fc-0000-4000-8000-000000000001"),
            "project", "8273c743-e0bb-4d93-90d4-391aa10d9151"),
        Roles.SYSTEM, "qits:agent");
  }

  static PublicPems.Pair pair() {
    Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    return PublicPems.make(NAMES, now.minus(1, ChronoUnit.DAYS), now.plus(60, ChronoUnit.DAYS), false);
  }

  @Test
  void anApplicationGetsTheKeyOnTheTlsListenerAndIsRecordedAsAHolder() {
    PublicCertificate held = stage.serve(pair());

    Response answer = KeyListener.https().header("Authorization", service("qits-edge")).get(A1);
    assertEquals(200, answer.statusCode(), answer.asString());
    assertEquals("\"" + held.serial() + "\"", answer.getHeader("ETag"));
    assertEquals("no-store", answer.getHeader("Cache-Control"));
    assertEquals(held.serial(), answer.jsonPath().getString("serial"));
    assertEquals("public", answer.jsonPath().getString("kind"));
    assertEquals(NAMES, answer.jsonPath().getList("names"));
    assertTrue(answer.jsonPath().getString("key").startsWith("-----BEGIN PRIVATE KEY-----"));
    assertTrue(answer.jsonPath().getString("chain").startsWith(answer.jsonPath().getString("certificate")));
    assertEquals(
        "certificates decision=SERVED kind=public principal=application:qits-edge serial="
            + held.serial(),
        audit.only());

    // The same serial again: 304, and the holder is still recorded.
    Response same =
        KeyListener.https()
            .header("Authorization", service("qits-mirror"))
            .header("If-None-Match", "\"" + held.serial() + "\"")
            .get(A1);
    assertEquals(304, same.statusCode());

    Response status = given().header("Authorization", service("qits-ci")).get(A2);
    assertEquals(200, status.statusCode(), status.asString());
    assertFalse(status.asString().contains("PRIVATE KEY"));
    assertEquals("follower", status.jsonPath().getString("mode"));
    assertEquals(held.serial(), status.jsonPath().getString("serial"));
    assertEquals(
        List.of("application:qits-edge", "application:qits-mirror"),
        status.jsonPath().getList("holders.holder"));
    assertEquals(
        List.of(held.serial(), held.serial()), status.jsonPath().getList("holders.serial"));
  }

  @Test
  void aHolderKeepsItsOldSerialUntilItAcknowledgesTheNewOneWithA304() {
    Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    PublicCertificate old =
        stage.serve(PublicPems.make(NAMES, now.minus(80, ChronoUnit.DAYS), now.plus(5, ChronoUnit.DAYS), false));
    assertEquals(
        304,
        KeyListener.https()
            .header("Authorization", service("qits-mirror"))
            .header("If-None-Match", "\"" + old.serial() + "\"")
            .get(A1)
            .statusCode());
    PublicCertificate current = stage.serve(pair());

    // Served the new one while it holds the old one: it may ignore it, so both are recorded.
    assertEquals(
        200,
        KeyListener.https()
            .header("Authorization", service("qits-mirror"))
            .header("If-None-Match", "\"" + old.serial() + "\"")
            .get(A1)
            .statusCode());
    Response status = given().header("Authorization", service("qits-ci")).get(A2);
    assertEquals(
        java.util.Set.of(old.serial(), current.serial()),
        java.util.Set.copyOf(status.jsonPath().getList("holders.serial")));

    // A 304 to a list that still names the old serial (a client that ignored the new one sends
    // both) acknowledges nothing.
    assertEquals(
        304,
        KeyListener.https()
            .header("Authorization", service("qits-mirror"))
            .header("If-None-Match", "\"" + old.serial() + "\", \"" + current.serial() + "\"")
            .get(A1)
            .statusCode());
    status = given().header("Authorization", service("qits-ci")).get(A2);
    assertEquals(
        java.util.Set.of(old.serial(), current.serial()),
        java.util.Set.copyOf(status.jsonPath().getList("holders.serial")));

    // A 304 for the new serial alone acknowledges it: the old row goes.
    assertEquals(
        304,
        KeyListener.https()
            .header("Authorization", service("qits-mirror"))
            .header("If-None-Match", "\"" + current.serial() + "\"")
            .get(A1)
            .statusCode());
    status = given().header("Authorization", service("qits-ci")).get(A2);
    assertEquals(List.of(current.serial()), status.jsonPath().getList("holders.serial"));
  }

  @Test
  void anUnknownSerialInIfNoneMatchRecordsNothing() {
    PublicCertificate held = stage.serve(pair());
    assertEquals(
        200,
        KeyListener.https()
            .header("Authorization", service("qits-mirror"))
            .header("If-None-Match", "\"abc123\"")
            .get(A1)
            .statusCode());
    Response status = given().header("Authorization", service("qits-ci")).get(A2);
    assertEquals(List.of(held.serial()), status.jsonPath().getList("holders.serial"));
  }

  @Test
  void theSerialIsTheCanonicalTextAndIfNoneMatchIgnoresCaseAndLeadingZeros() {
    PublicPems.Pair pair = pair();
    PublicCertificate held = stage.serve(pair);
    String canonical = pair.leaf().getSerialNumber().toString(16);
    assertEquals(canonical, held.serial());
    Response answer = KeyListener.https().header("Authorization", service("qits-edge")).get(A1);
    assertEquals(canonical, answer.jsonPath().getString("serial"));
    assertEquals("\"" + canonical + "\"", answer.getHeader("ETag"));

    // As tools print it: the DER bytes, a leading zero, upper case.
    String printed = "00" + canonical.toUpperCase(java.util.Locale.ROOT);
    for (String tag : List.of("\"" + printed + "\"", "W/\"" + printed + "\"", "\"x\", \"" + printed + "\"")) {
      assertEquals(
          304,
          KeyListener.https()
              .header("Authorization", service("qits-mirror"))
              .header("If-None-Match", tag)
              .get(A1)
              .statusCode(),
          tag);
    }
    assertEquals(
        200,
        KeyListener.https()
            .header("Authorization", service("qits-mirror"))
            .header("If-None-Match", "\"" + canonical + "0\"")
            .get(A1)
            .statusCode());
    Response status = given().header("Authorization", service("qits-ci")).get(A2);
    assertEquals(List.of(canonical, canonical), status.jsonPath().getList("holders.serial"));
  }

  @Test
  void plainHttpAnswers404EvenToAnApplication() {
    stage.serve(pair());
    Response answer = given().header("Authorization", service("qits-edge")).get(A1);
    assertEquals(404, answer.statusCode());
    assertFalse(answer.asString().contains("PRIVATE KEY"));
    assertEquals(404, given().get(A1).statusCode(), "even before authentication");
  }

  @Test
  void anAgentAPersonAndAnExchangedTokenAre403() {
    stage.serve(pair());
    String person =
        ContractCallers.token(Map.of("sub", "p", "credential_type", "cli"), Roles.SYSTEM, Roles.ADMIN);
    String exchanged =
        ContractCallers.token(
            Map.of(
                "sub", "dev-qits-ci",
                "groups", List.of(Roles.SYSTEM, "clients/dev-qits-ci"),
                "act", Map.of("sub", "someone")),
            Roles.SYSTEM);
    String noSystem =
        ContractCallers.token(
            Map.of("sub", "dev-qits-ci", "groups", List.of("clients/dev-qits-ci")), "qits:read");
    for (String caller : List.of(agent(), person, exchanged, noSystem)) {
      Response answer = KeyListener.https().header("Authorization", caller).get(A1);
      assertEquals(403, answer.statusCode(), answer.asString());
      assertFalse(answer.asString().contains("PRIVATE KEY"));
    }
    assertEquals(401, KeyListener.https().get(A1).statusCode());
    assertTrue(
        audit.lines().stream().allMatch(l -> l.message().contains("decision=REFUSED kind=public")),
        audit.lines().toString());
  }

  @Test
  void noCertificateYetIs503() {
    // Nothing held and no ACTIVE anchor, so no temporary certificate can be made either (qits-3257;
    // with an anchor, TemporaryCertificateTest shows the temporary one served instead).
    ca.stage();
    Response answer = KeyListener.https().header("Authorization", service("qits-edge")).get(A1);
    assertEquals(503, answer.statusCode());
    assertEquals("no certificate yet", answer.jsonPath().getString("error"));
    Response status = given().header("Authorization", service("qits-ci")).get(A2);
    assertEquals(200, status.statusCode());
    assertEquals(null, status.jsonPath().getString("serial"));
    assertEquals(401, given().get(A2).statusCode());
  }

  @Test
  void theTlsListenerPresentsAPlatformLeafForItsWireAlias() throws Exception {
    // The suite staged a new anchor after startup; the listener's leaf follows it on renewal.
    own.renew();
    X509Certificate[] chain = KeyListener.serverChain();
    X509Certificate leaf = chain[0];
    leaf.verify(anchors.signer().orElseThrow().anchor().certificate().getPublicKey());
    assertNotNull(leaf.getSubjectAlternativeNames());
    assertEquals(
        List.of("dev-qits-certificates"),
        leaf.getSubjectAlternativeNames().stream().map(n -> n.get(1).toString()).toList());
  }
}
