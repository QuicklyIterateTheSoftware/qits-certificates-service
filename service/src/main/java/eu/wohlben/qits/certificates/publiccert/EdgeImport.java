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
 * <p>Off in writer mode, and when no import directory is set.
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
    Optional<PublicCertificate> served = certificates.current();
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
