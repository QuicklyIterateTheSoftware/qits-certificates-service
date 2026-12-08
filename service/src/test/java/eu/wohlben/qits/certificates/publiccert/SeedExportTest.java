package eu.wohlben.qits.certificates.publiccert;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.wohlben.qits.certificates.support.Ca;
import eu.wohlben.qits.certificates.support.StubAcmeOrders;
import eu.wohlben.qits.certificates.support.TestClock;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import jakarta.inject.Inject;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * A cold boot (qits-3273): the seed stack starts this service as the writer on an empty store with
 * an export directory. The seed registry reads {@code current/tls.{crt,key}} there: the temporary
 * platform-CA certificate at once, the Let's Encrypt one once the first order lands.
 */
@QuarkusTest
@TestProfile(SeedExportTest.SeedProfile.class)
class SeedExportTest {

  static final Path EXPORT = Path.of("target/seed-export-test");

  /** As the bootstrap's seed stack starts it: writer, production, an export directory. */
  public static class SeedProfile implements QuarkusTestProfile {
    @Override
    public Map<String, String> getConfigOverrides() {
      return Map.of(
          "qits.certificates.acme.writer", "true",
          "qits.certificates.acme.mode", "production",
          "qits.certificates.acme.export-dir", EXPORT.toString());
    }
  }

  @Inject PublicCertificateStage stage;

  @Inject PublicCertificates certificates;

  @Inject TemporaryCertificate temporary;

  @Inject PublicCertificateManager manager;

  @Inject StubAcmeOrders orders;

  @Inject TestClock clock;

  @Inject Ca ca;

  @BeforeEach
  void empty() {
    ca.stage(Ca.ACTIVE);
    clock.reset();
    stage.empty();
    PublicCertificateStage.delete(EXPORT);
  }

  static String exported(String file) throws Exception {
    return Files.readString(EXPORT.resolve("current").resolve(file), StandardCharsets.US_ASCII);
  }

  @Test
  void aWriterOnAnEmptyStoreExportsTheTemporaryCertificateThenTheOrderedOne() throws Exception {
    PublicCertificate temp = temporary.ensure().orElseThrow();
    assertTrue(temp.temporary());
    assertEquals(temp.chainPem(), exported(SeedExport.CERTIFICATE_FILE));
    assertEquals(temp.keyPem(), exported(SeedExport.KEY_FILE));

    // The writer orders: no Let's Encrypt certificate is held, the temporary one never counts.
    assertEquals(PublicCertificateManager.Outcome.ORDERED, manager.reconcileSafely());
    assertEquals(1, orders.placed().size());
    assertEquals(AcmeSettings.Mode.PRODUCTION, orders.placed().get(0).mode());

    PublicCertificate real = certificates.trusted().orElseThrow();
    assertFalse(real.temporary());
    assertEquals(real.chainPem(), exported(SeedExport.CERTIFICATE_FILE));
    assertEquals(real.keyPem(), exported(SeedExport.KEY_FILE));
    assertEquals(
        EXPORT.resolve("versions").resolve(real.serial()).toAbsolutePath(),
        EXPORT.resolve("current").toRealPath());
  }

  @Test
  void theSameSerialIsWrittenOnceAndOldVersionsArePruned() throws Exception {
    temporary.ensure();
    manager.reconcileSafely();
    String real = certificates.trusted().orElseThrow().serial();
    // A third serial: the oldest version goes, the previous one stays.
    clock.set(certificates.trusted().orElseThrow().notAfter().minusSeconds(3600));
    assertEquals(PublicCertificateManager.Outcome.ORDERED, manager.reconcileSafely());
    String renewed = certificates.trusted().orElseThrow().serial();

    List<String> versions;
    try (Stream<Path> listed = Files.list(EXPORT.resolve("versions"))) {
      versions = listed.map(p -> p.getFileName().toString()).sorted().toList();
    }
    assertEquals(List.of(real, renewed).stream().sorted().toList(), versions);

    // Reading the same store again writes nothing new.
    long before = Files.getLastModifiedTime(EXPORT.resolve("versions").resolve(renewed)).toMillis();
    certificates.reload(PublicSerials.Source.ORDERED);
    assertEquals(
        before, Files.getLastModifiedTime(EXPORT.resolve("versions").resolve(renewed)).toMillis());
  }

  @Test
  void theKeyFileIsNotWorldReadable() throws Exception {
    temporary.ensure();
    String permissions =
        java.nio.file.attribute.PosixFilePermissions.toString(
            Files.getPosixFilePermissions(EXPORT.resolve("current").resolve(SeedExport.KEY_FILE)));
    assertEquals("rw-r-----", permissions);
  }
}
