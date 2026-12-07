package eu.wohlben.qits.certificates.publiccert;

import eu.wohlben.qits.certificates.acme.PemCertificateStore;
import eu.wohlben.qits.id.Ids;
import io.quarkus.scheduler.Scheduled;
import io.quarkus.scheduler.Scheduled.ConcurrentExecution;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.util.Arrays;
import java.util.Optional;
import org.jboss.logging.Logger;

/**
 * Follower mode (qits-3257): takes over the certificate and the ACME account the edges hold, so
 * this service serves exactly what they serve and never orders the same names a second time.
 *
 * <p>Each minute it reads {@code <import-dir>/current/lets-encrypt.{crt,key}} from the edges'
 * read-only volume. A certificate whose serial differs from the one served, and that is not older,
 * is installed into {@code <public-dir>/production} as a new generation and served. The
 * production account key {@code <import-dir>/acme/production/account.key} is copied beside it, so
 * the writer later logs in to the same account.
 *
 * <p>A self-signed placeholder and a platform-CA certificate are never imported. An import is
 * compared with the trusted certificate only, so it always replaces the temporary one.
 *
 * <p>Off when no import directory is set. In writer mode nothing is imported; the volume is only
 * watched for changes ({@link #watchOnce()}).
 */
@ApplicationScoped
public class EdgeImport {

  private static final Logger LOG = Logger.getLogger(EdgeImport.class);

  @Inject AcmeSettings settings;

  @Inject PublicCertificates certificates;

  @Scheduled(
      every = "1m",
      concurrentExecution = ConcurrentExecution.SKIP,
      identity = "public-certificate-import")
  void scheduled() {
    try {
      if (settings.writer()) {
        watchOnce();
        return;
      }
      importOnce();
    } catch (Exception failure) {
      LOG.warnf(
          "importing the edges' certificate failed: %s; the served one stays", failure.getMessage());
    }
  }

  /**
   * One import pass.
   *
   * @return whether a new certificate was installed
   */
  public synchronized boolean importOnce() throws Exception {
    if (settings.writer() || settings.importDir().isEmpty()) {
      return false;
    }
    Path source = settings.importDir().get();
    copyAccountKey(source);
    Path current = source.resolve("current");
    Path chainFile = current.resolve(PublicCertificate.CERTIFICATE_FILE);
    Path keyFile = current.resolve(PublicCertificate.KEY_FILE);
    if (!Files.isRegularFile(chainFile) || !Files.isRegularFile(keyFile)) {
      LOG.debugf("the edges hold no certificate in %s yet", current);
      return false;
    }
    String chain = Files.readString(chainFile, StandardCharsets.US_ASCII);
    String key = Files.readString(keyFile, StandardCharsets.US_ASCII);
    PublicCertificate imported = PublicCertificate.of(chain, key);
    String refusal = notImportable(imported);
    if (refusal != null) {
      if (!imported.serial().equals(refused)) {
        refused = imported.serial();
        LOG.warnf("the edges' certificate %s is not imported: %s", imported.serial(), refusal);
      }
      return false;
    }
    // Against the TRUSTED certificate: an import always replaces the temporary one.
    Optional<PublicCertificate> served = certificates.trusted();
    if (served.isPresent() && served.get().serial().equals(imported.serial())) {
      return false;
    }
    if (served.isPresent() && imported.notAfter().isBefore(served.get().notAfter())) {
      LOG.debugf(
          "the edges' certificate %s expires before the served %s; it is not imported",
          imported.serial(), served.get().serial());
      return false;
    }
    KeyPair pair = PublicCertificate.keyPair(key);
    new PemCertificateStore(certificates.servedStore()).install(pair, chain);
    LOG.infof(
        "imported the edges' public certificate %s (%d names, expires %s)",
        imported.serial(), imported.names().size(), imported.notAfter());
    certificates.reload(PublicSerials.Source.IMPORTED);
    return true;
  }

  /** The serial last refused, so the WARN is written once per serial. */
  private volatile String refused;

  /** The edges' serial a writer saw last ({@link #watchOnce()}). */
  private volatile String watchedLast;

  /**
   * Why {@code imported} is not a Let's Encrypt certificate, or null: a self-signed placeholder
   * (the bootstrap writes one so an edge can start) or a platform-CA certificate.
   */
  static String notImportable(PublicCertificate imported) {
    if (imported.temporary()) {
      return "it is signed by the platform CA, not by Let's Encrypt";
    }
    java.security.cert.X509Certificate leaf = imported.chain()[0];
    if (leaf.getSubjectX500Principal().equals(leaf.getIssuerX500Principal())) {
      return "it is self-signed (a placeholder)";
    }
    return null;
  }

  /**
   * Writer mode (cutover C2): nothing is imported, but the read-only mount stays one release as a
   * check that no edge still orders.
   *
   * <p>Since edge release 2 the private edge fetches A1 and copies a newer certificate onto this
   * volume, so the volume moving to the serial this service serves is EXPECTED: it is this
   * writer's own certificate coming back, and it is neither reported nor imported. A certificate
   * on the volume that is neither the one served nor the one seen last is a second writer, and
   * two writers order the same names twice (Let's Encrypt allows 5 duplicates a week): an ERROR on
   * each such change.
   *
   * @return whether the volume changed this pass to a certificate this service does not serve
   */
  public synchronized boolean watchOnce() throws Exception {
    if (!settings.writer() || settings.importDir().isEmpty()) {
      return false;
    }
    Path current = settings.importDir().get().resolve("current");
    Path chainFile = current.resolve(PublicCertificate.CERTIFICATE_FILE);
    Path keyFile = current.resolve(PublicCertificate.KEY_FILE);
    if (!Files.isRegularFile(chainFile) || !Files.isRegularFile(keyFile)) {
      return false;
    }
    String serial =
        PublicCertificate.of(
                Files.readString(chainFile, StandardCharsets.US_ASCII),
                Files.readString(keyFile, StandardCharsets.US_ASCII))
            .serial();
    String served = certificates.trusted().map(PublicCertificate::serial).orElse(null);
    String before = watchedLast;
    watchedLast = serial;
    if (before == null) {
      LOG.infof(
          "writer mode: the edges' volume holds %s, this service serves %s; only this service's"
              + " own serial may appear there now",
          serial, served);
      return false;
    }
    if (serial.equals(before)) {
      return false;
    }
    if (serial.equals(served)) {
      LOG.infof(
          "writer mode: the edges' volume now holds %s, the certificate this service serves", serial);
      return false;
    }
    LOG.errorf(
        "writer mode: the edges' volume changed to %s (it held %s), and this service serves %s. An"
            + " edge still orders the public certificate, so two writers order the same names."
            + " Turn this service back to follower mode (QITS_CERTIFICATES_ACME_WRITER=false) or"
            + " stop the edge's ACME.",
        serial, before, served);
    return true;
  }

  /** Copies the production account key when it is new or changed; written as 0600. */
  private void copyAccountKey(Path source) throws IOException {
    Path from = source.resolve("acme").resolve("production").resolve("account.key");
    if (!Files.isRegularFile(from)) {
      return;
    }
    Path to = certificates.account(AcmeSettings.Mode.PRODUCTION).resolve("account.key");
    byte[] bytes = Files.readAllBytes(from);
    if (Files.isRegularFile(to) && Arrays.equals(bytes, Files.readAllBytes(to))) {
      return;
    }
    Files.createDirectories(to.getParent());
    Path temporary = to.resolveSibling("account.key." + Ids.newId() + ".tmp");
    Files.write(temporary, bytes);
    try {
      Files.setPosixFilePermissions(temporary, PosixFilePermissions.fromString("rw-------"));
    } catch (UnsupportedOperationException ignored) {
      // The volume is POSIX; a test file system may not be.
    }
    Files.move(temporary, to, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    LOG.info("imported the edges' production ACME account key");
  }
}
