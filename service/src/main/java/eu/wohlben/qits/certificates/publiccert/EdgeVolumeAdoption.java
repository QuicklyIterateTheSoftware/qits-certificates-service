package eu.wohlben.qits.certificates.publiccert;

import eu.wohlben.qits.certificates.acme.PemCertificateStore;
import eu.wohlben.qits.id.Ids;
import io.quarkus.runtime.StartupEvent;
import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.util.Optional;
import org.jboss.logging.Logger;

/**
 * TEMPORARY (qits-3257 cleanup, removed with the mount in the next release): takes from the edges'
 * old certificate volume ({@link AcmeSettings#importDir()}) what this service's own store lacks,
 * once, at start. Nothing is read after that, and nothing in the own store is ever replaced:
 *
 * <ul>
 *   <li>the production ACME account key, copied only when the own store has none;
 *   <li>the Let's Encrypt certificate, installed only when the own store holds none or one that
 *       ends earlier. A self-signed placeholder and a platform-CA certificate are never taken.
 * </ul>
 *
 * <p>Runs again at every start and finds nothing to do, so it is idempotent. No key material is
 * logged.
 */
@ApplicationScoped
public class EdgeVolumeAdoption {

  private static final Logger LOG = Logger.getLogger(EdgeVolumeAdoption.class);

  @Inject AcmeSettings settings;

  @Inject PublicCertificates certificates;

  /** What one pass took. */
  public record Adopted(boolean accountKey, Optional<String> certificate) {
    static final Adopted NOTHING = new Adopted(false, Optional.empty());
  }

  /** After {@link PublicCertificates} read its store (10), before the temporary certificate. */
  void start(@Observes @Priority(11) StartupEvent ignored) {
    try {
      adopt();
    } catch (Exception failure) {
      // The own store stays as it is; OwnStoreReport says what it holds.
      LOG.errorf(
          "reading the edges' old certificate volume failed: %s; the own store is used as it is",
          failure.toString());
    }
  }

  /** One pass. */
  public synchronized Adopted adopt() throws Exception {
    Optional<Path> configured = settings.importDir();
    if (configured.isEmpty() || !Files.isDirectory(configured.get())) {
      LOG.infof(
          "no old edge certificate volume at %s; the own store is used alone",
          configured.map(Path::toString).orElse("(not set)"));
      return Adopted.NOTHING;
    }
    Path source = configured.get();
    boolean key = adoptAccountKey(source);
    Optional<String> certificate = adoptCertificate(source);
    if (!key && certificate.isEmpty()) {
      LOG.infof("the edges' old volume %s holds nothing the own store lacks", source);
    }
    return new Adopted(key, certificate);
  }

  /** Copies the production account key when the own store has none; written as 0600. */
  private boolean adoptAccountKey(Path source) throws Exception {
    Path from = source.resolve("acme").resolve("production").resolve("account.key");
    if (!Files.isRegularFile(from)) {
      return false;
    }
    Path to = certificates.account(AcmeSettings.Mode.PRODUCTION).resolve("account.key");
    if (Files.isRegularFile(to)) {
      if (!java.util.Arrays.equals(Files.readAllBytes(from), Files.readAllBytes(to))) {
        LOG.warnf(
            "the own store already holds a production ACME account key (%s) and the edges' old"
                + " volume holds another; the own one stays",
            OwnStoreReport.thumbprint(to));
      }
      return false;
    }
    Files.createDirectories(to.getParent());
    Path temporary = to.resolveSibling("account.key." + Ids.newId() + ".tmp");
    Files.write(temporary, Files.readAllBytes(from));
    try {
      Files.setPosixFilePermissions(temporary, PosixFilePermissions.fromString("rw-------"));
    } catch (UnsupportedOperationException ignored) {
      // The volume is POSIX; a test file system may not be.
    }
    Files.move(temporary, to, StandardCopyOption.ATOMIC_MOVE);
    LOG.infof(
        "took the production ACME account key (%s) from the edges' old volume into the own store %s",
        OwnStoreReport.thumbprint(to), to);
    return true;
  }

  /** Installs the old volume's certificate when the own store holds none or an earlier one. */
  private Optional<String> adoptCertificate(Path source) throws Exception {
    Path current = source.resolve("current");
    Path chainFile = current.resolve(PublicCertificate.CERTIFICATE_FILE);
    Path keyFile = current.resolve(PublicCertificate.KEY_FILE);
    if (!Files.isRegularFile(chainFile) || !Files.isRegularFile(keyFile)) {
      return Optional.empty();
    }
    String chain = Files.readString(chainFile, StandardCharsets.US_ASCII);
    String key = Files.readString(keyFile, StandardCharsets.US_ASCII);
    PublicCertificate old = PublicCertificate.ofDeployerFiles(chain, key);
    String refusal = notAdoptable(old);
    if (refusal != null) {
      LOG.infof("the edges' old certificate %s is not taken: %s", old.serial(), refusal);
      return Optional.empty();
    }
    Optional<PublicCertificate> own = certificates.trusted();
    if (own.isPresent() && !old.notAfter().isAfter(own.get().notAfter())) {
      return Optional.empty();
    }
    KeyPair pair = new KeyPair(old.chain()[0].getPublicKey(), old.key());
    // Wall time: the certificate comes from outside, not from this service's clock.
    new PemCertificateStore(certificates.servedStore()).install(pair, chain);
    LOG.infof(
        "took the public certificate %s (%d names, until %s) from the edges' old volume into the"
            + " own store",
        old.serial(), old.names().size(), old.notAfter());
    certificates.reload(PublicSerials.Source.IMPORTED);
    return Optional.of(old.serial());
  }

  /**
   * Why {@code old} is not a Let's Encrypt certificate, or null: a platform-CA certificate, or a
   * self-signed placeholder (the bootstrap wrote one so an edge could start).
   */
  static String notAdoptable(PublicCertificate old) {
    if (old.temporary()) {
      return "it is signed by the platform CA, not by Let's Encrypt";
    }
    X509Certificate leaf = old.chain()[0];
    if (leaf.getSubjectX500Principal().equals(leaf.getIssuerX500Principal())) {
      return "it is self-signed (a placeholder)";
    }
    return null;
  }
}
