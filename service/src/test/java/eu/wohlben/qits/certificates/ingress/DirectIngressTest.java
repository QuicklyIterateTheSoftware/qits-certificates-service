package eu.wohlben.qits.certificates.ingress;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.wohlben.qits.certificates.api.Roles;
import eu.wohlben.qits.certificates.publiccert.PublicCertificate;
import eu.wohlben.qits.certificates.publiccert.PublicCertificateStage;
import eu.wohlben.qits.certificates.support.Ca;
import eu.wohlben.qits.certificates.support.ContractCallers;
import eu.wohlben.qits.certificates.support.KeyListener;
import eu.wohlben.qits.certificates.support.PublicPems;
import eu.wohlben.qits.ingress.tls.WildcardListener;
import eu.wohlben.qits.servicemock.idp.MockIdp;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.vertx.core.Vertx;
import io.vertx.core.http.HttpClient;
import io.vertx.core.http.HttpClientOptions;
import io.vertx.core.http.HttpMethod;
import io.vertx.core.http.RequestOptions;
import io.vertx.core.json.JsonObject;
import io.vertx.core.net.SocketAddress;
import jakarta.inject.Inject;
import java.net.URL;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.eclipse.microprofile.config.ConfigProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * qits-certificates with {@code tls: wildcard} (qits-3260): the key listener on 8443 keeps its own
 * certificate and its one caller, the deployer, dialling the wire alias with a {@code qits:system}
 * bearer; the platform certificate is served on a separate listener (443 live, a free port here)
 * that never hands out the key; the gate holds on 8080, 8443 and 443, with health and the anchors
 * open; 421 only on 443.
 */
@QuarkusTest
@TestProfile(DirectIngressProfile.class)
class DirectIngressTest {

  static final String KEY = "/certificates/api/public-certificate";

  static final String ANCHORS = "/certificates/api/anchors";

  static final List<String> NAMES = List.of("example.test", "*.example.test", "*.qits.example.test");

  MockIdp idp;

  @Inject Vertx vertx;

  @Inject WildcardListener wildcard;

  @Inject PublicCertificateStage stage;

  @Inject Ca ca;

  @TestHTTPResource("/")
  URL plain;

  record Answer(int status, List<String> challenges, String body, X509Certificate served) {}

  @BeforeEach
  void fresh() {
    idp.reset();
    ca.stage(Ca.ACTIVE);
    stage.empty();
  }

  private Answer get(int port, boolean ssl, String host, String path, String authorization)
      throws Exception {
    HttpClient client =
        vertx.createHttpClient(
            new HttpClientOptions()
                .setSsl(ssl)
                .setTrustAll(true)
                .setVerifyHost(false)
                .setKeepAlive(false));
    RequestOptions options =
        new RequestOptions()
            .setMethod(HttpMethod.GET)
            .setServer(SocketAddress.inetSocketAddress(port, plain.getHost()))
            .setHost(host)
            .setPort(port)
            .setURI(path);
    if (authorization != null) {
      options.addHeader("Authorization", authorization);
    }
    try {
      return client
          .request(options)
          .compose(
              request ->
                  request
                      .send()
                      .compose(
                          response ->
                              response
                                  .body()
                                  .map(
                                      body -> {
                                        X509Certificate served = null;
                                        if (ssl) {
                                          try {
                                            served =
                                                (X509Certificate)
                                                    request.connection().peerCertificates().get(0);
                                          } catch (Exception e) {
                                            throw new IllegalStateException(e);
                                          }
                                        }
                                        return new Answer(
                                            response.statusCode(),
                                            response.headers().getAll("WWW-Authenticate"),
                                            body.toString(),
                                            served);
                                      })))
          .toCompletionStage()
          .toCompletableFuture()
          .get(10, TimeUnit.SECONDS);
    } finally {
      client.close();
    }
  }

  private Answer onPlain(String path, String authorization) throws Exception {
    return get(plain.getPort(), false, "localhost", path, authorization);
  }

  private Answer onKeyListener(String host, String path, String authorization) throws Exception {
    return get(KeyListener.port(), true, host, path, authorization);
  }

  private Answer onWildcard(String host, String path, String authorization) throws Exception {
    return get(wildcard.port(), true, host, path, authorization);
  }

  /** The deployer's bearer as the gate checks it, and as the service then reads it. */
  private String deployer() {
    String sub = "dev-qits-deployments";
    List<String> groups = List.of(Roles.SYSTEM, "clients/" + sub);
    String jwt =
        idp.token().subject(sub).audience("qits-platform").groups(groups.toArray(String[]::new)).mint();
    return ContractCallers.named(
        "Bearer " + jwt, Map.of("sub", sub, "groups", groups, "project", "*"), Roles.SYSTEM);
  }

  @Test
  void theLibraryLeavesTheKeyListenerItsPortAndCertificate() throws Exception {
    var config = ConfigProvider.getConfig();
    assertEquals(
        "qits-certificates-server", config.getValue("quarkus.http.tls-configuration-name", String.class));
    assertTrue(wildcard.port() > 0, "the separate listener is up");
    X509Certificate own = onKeyListener(DirectIngressProfile.ALIAS, ANCHORS, null).served();
    X509Certificate platform = onWildcard(DirectIngressProfile.HOST, ANCHORS, null).served();
    assertTrue(platform.getSubjectX500Principal().getName().contains("*.qits.example.test"));
    assertTrue(
        !own.getSubjectX500Principal().getName().contains("*.qits.example.test"),
        own.getSubjectX500Principal().getName());
    assertNotEquals(own.getSerialNumber(), platform.getSerialNumber());
  }

  @Test
  void theDeployerFetchesTheKeyOnTheKeyListenerByItsAliasAndNowhereElse() throws Exception {
    PublicCertificate held =
        stage.serve(
            PublicPems.make(
                NAMES,
                Instant.now().minus(1, ChronoUnit.DAYS),
                Instant.now().plus(60, ChronoUnit.DAYS),
                false));
    String bearer = deployer();
    // The gate's check and the alias, which is no name the platform certificate carries: no 421.
    Answer fetched = onKeyListener(DirectIngressProfile.ALIAS, KEY, bearer);
    assertEquals(200, fetched.status(), fetched.body());
    JsonObject body = new JsonObject(fetched.body());
    assertEquals(held.serial(), body.getString("serial"));
    assertTrue(body.getString("key").startsWith("-----BEGIN PRIVATE KEY-----"));
    // The key has one listener.
    assertEquals(404, onWildcard(DirectIngressProfile.HOST, KEY, bearer).status());
    assertEquals(404, onPlain(KEY, bearer).status());
    // Without a credential the gate refuses before anything else.
    assertEquals(401, onKeyListener(DirectIngressProfile.ALIAS, KEY, null).status());
  }

  @Test
  void theAnchorsAndHealthStayOpenOnEveryPort() throws Exception {
    assertEquals(200, onPlain(ANCHORS, null).status());
    assertEquals(200, onKeyListener(DirectIngressProfile.ALIAS, ANCHORS, null).status());
    assertEquals(200, onWildcard(DirectIngressProfile.HOST, ANCHORS, null).status());
    assertNotEquals(401, onPlain("/certificates/q/health/live", null).status());
    // Only the exact path: rotate is the admin's.
    assertEquals(401, onPlain(ANCHORS + "/rotate", null).status());
  }

  @Test
  void everyOtherPathNeedsACredentialOnEveryPort() throws Exception {
    String path = "/certificates/api/public-certificate/status";
    Answer plainAnswer = onPlain(path, null);
    assertEquals(401, plainAnswer.status());
    assertEquals(
        List.of(
            "Bearer realm=\"localhost:" + plain.getPort() + "\"",
            "Basic realm=\"localhost:" + plain.getPort() + "\""),
        plainAnswer.challenges());
    assertEquals(401, onKeyListener(DirectIngressProfile.ALIAS, path, null).status());
    assertEquals(401, onWildcard(DirectIngressProfile.HOST, path, null).status());
    assertEquals(401, onPlain("/certificates/q/metrics", null).status());
  }

  @Test
  void aForeignNameIs421On443Only() throws Exception {
    assertEquals(421, onWildcard("ci.qits.example.test", ANCHORS, null).status());
    assertEquals(421, onWildcard(DirectIngressProfile.ALIAS, ANCHORS, null).status());
    assertEquals(200, onKeyListener("ci.qits.example.test", ANCHORS, null).status());
  }
}
