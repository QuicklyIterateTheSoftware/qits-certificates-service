package eu.wohlben.qits.certificates.publiccert;

import io.quarkus.runtime.StartupEvent;
import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import org.jboss.logging.Logger;

/**
 * Says at each start what the own store holds: the ACME account key of the mode this service
 * orders from (by its public key's SHA-256, never the key) and the Let's Encrypt certificate
 * served (qits-3257). A missing key is logged at ERROR and does not stop the start: the service
 * still serves, and the next order registers a new account.
 */
@ApplicationScoped
public class OwnStoreReport {

  private static final Logger LOG = Logger.getLogger(OwnStoreReport.class);

  @Inject AcmeSettings settings;

  @Inject PublicCertificates certificates;

  /** After {@link PublicCertificates} read its store (10). */
  void start(@Observes @Priority(12) StartupEvent ignored) {
    report();
  }

  /** The line, also returned for the suite. */
  public String report() {
    AcmeSettings.Mode mode = settings.mode();
    if (mode == AcmeSettings.Mode.OFF) {
      String line = "own store: ACME mode off; this service orders nothing";
      LOG.info(line);
      return line;
    }
    Path key = certificates.account(mode).resolve("account.key");
    String certificate =
        certificates
            .trusted()
            .map(held -> "serves certificate " + held.serial() + " until " + held.notAfter())
            .orElse("holds no Let's Encrypt certificate");
    if (Files.isRegularFile(key)) {
      String line =
          "own store: the "
              + mode.name().toLowerCase(java.util.Locale.ROOT)
              + " ACME account key is present ("
              + thumbprint(key)
              + ") and the store "
              + certificate;
      LOG.info(line);
      return line;
    }
    String line =
        "own store: NO "
            + mode.name().toLowerCase(java.util.Locale.ROOT)
            + " ACME account key at "
            + key
            + "; the next order registers a new account. The store "
            + certificate;
    LOG.error(line);
    return line;
  }

  /** {@code public key sha256 <first 16 hex>}, or why the key cannot be read. Never the key. */
  static String thumbprint(Path key) {
    try {
      byte[] encoded =
          PublicCertificate.keyPair(Files.readString(key, StandardCharsets.US_ASCII))
              .getPublic()
              .getEncoded();
      String hex = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(encoded));
      return "public key sha256 " + hex.substring(0, 16);
    } catch (Exception unreadable) {
      return "unreadable: " + unreadable.getClass().getSimpleName();
    }
  }
}
