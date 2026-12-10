package eu.wohlben.qits.certificates.publiccert;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import eu.wohlben.qits.certificates.ingress.TlsFiles;
import eu.wohlben.qits.ingress.tls.PemPair;
import io.smallrye.config.PropertiesConfigSource;
import io.smallrye.config.SmallRyeConfigBuilder;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Which names a certificate on the 443 listener must cover (qits-3258). */
class OwnPublicCertificateTest {

  @Test
  void aWildcardCoversOneLabelOnly() {
    List<String> names = List.of("example.test", "*.qits.example.test");
    assertTrue(OwnPublicCertificate.covers(names, "certificates.qits.example.test"));
    assertTrue(OwnPublicCertificate.covers(names, "Example.Test"));
    assertFalse(OwnPublicCertificate.covers(names, "a.b.qits.example.test"));
    assertFalse(OwnPublicCertificate.covers(names, "qits.example.test"));
    assertFalse(OwnPublicCertificate.covers(names, "other.test"));
  }

  // --- the deployer's files (qits-3258): 2026.1210.10952 did not start on them ----------------

  @TempDir Path dir;

  private OwnPublicCertificate source(Path cert, Path key) {
    OwnPublicCertificate source = new OwnPublicCertificate();
    source.config =
        new SmallRyeConfigBuilder()
            .withSources(
                new PropertiesConfigSource(
                    Map.of(
                        OwnPublicCertificate.CERT_FILE, cert.toString(),
                        OwnPublicCertificate.KEY_FILE, key.toString(),
                        OwnPublicCertificate.SERVED_HOSTS, "certificates.qits.example.test"),
                    "test",
                    500))
            .build();
    return source;
  }

  private void startsOnTheDeployersFiles(String algorithm) throws Exception {
    TlsFiles files = new TlsFiles(dir);
    BigInteger serial = files.write(7, algorithm);
    assertTrue(Files.readString(files.key).startsWith("-----BEGIN PRIVATE KEY-----"));
    OwnPublicCertificate source = source(files.cert, files.key);
    PemPair served = source.current();
    // Served as the deployer wrote them, as qits-ingress-core's FileCertificateSource does.
    assertEquals(Files.readString(files.cert), served.certificateChain());
    assertEquals(Files.readString(files.key), served.privateKey());
    assertEquals(serial.toString(16), source.served().orElseThrow().serial());
  }

  @Test
  void itStartsOnTheDeployersEcPair() throws Exception {
    startsOnTheDeployersFiles("EC");
  }

  @Test
  void itStartsOnTheDeployersRsaPair() throws Exception {
    startsOnTheDeployersFiles("RSA");
  }

  @Test
  void aPairItCannotReadIsStillServed_asFileCertificateSourceWould() throws Exception {
    Path cert = Files.writeString(dir.resolve("odd.crt"), "not a certificate");
    Path key = Files.writeString(dir.resolve("odd.key"), "not a key");
    OwnPublicCertificate source = source(cert, key);
    PemPair served = source.current();
    assertEquals("not a certificate", served.certificateChain());
    assertEquals(Optional.empty(), source.served());
  }

  @Test
  void aMissingFileStopsTheStart_asFileCertificateSourceWould() {
    OwnPublicCertificate source = source(dir.resolve("gone.crt"), dir.resolve("gone.key"));
    assertThrows(IllegalStateException.class, source::current);
  }

  @Test
  void aStoreCertificateReplacesFilesItCouldNotRead_andReachesTheListenerAsPkcs8() throws Exception {
    Path cert = Files.writeString(dir.resolve("odd.crt"), "not a certificate");
    Path key = Files.writeString(dir.resolve("odd.key"), "not a key");
    OwnPublicCertificate source = source(cert, key);
    source.current();
    // The store's format: acme4j's EC key pair PEM.
    eu.wohlben.qits.certificates.support.PublicPems.Pair stored =
        eu.wohlben.qits.certificates.support.PublicPems.make(
            List.of("*.qits.example.test"),
            java.time.Instant.now().minus(java.time.Duration.ofDays(1)),
            java.time.Instant.now().plus(java.time.Duration.ofDays(60)),
            false);
    assertTrue(stored.keyPem().contains("BEGIN EC PRIVATE KEY"), stored.keyPem());
    assertTrue(source.offer(Optional.of(PublicCertificate.of(stored.chainPem(), stored.keyPem()))));
    PemPair served = source.current();
    assertTrue(served.privateKey().startsWith("-----BEGIN PRIVATE KEY-----"), "PKCS#8 for the listener");
    assertEquals(stored.serial(), source.served().orElseThrow().serial());
  }
}
