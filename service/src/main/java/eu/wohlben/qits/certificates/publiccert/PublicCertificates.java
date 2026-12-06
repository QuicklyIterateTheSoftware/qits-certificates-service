package eu.wohlben.qits.certificates.publiccert;

import io.quarkus.runtime.StartupEvent;
import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Optional;
import org.jboss.logging.Logger;

/**
 * The public certificate this service serves, held in memory and read from its store.
 *
 * <p>The served store is {@code <public-dir>/production} in follower mode (the imports land there)
 * and {@code <public-dir>/<mode>} in writer mode. The staging proof's store is never served.
 */
@ApplicationScoped
public class PublicCertificates {

  private static final Logger LOG = Logger.getLogger(PublicCertificates.class);

  @Inject AcmeSettings settings;

  @Inject PublicSerials serials;

  @Inject IssuedAnnouncer announcer;

  private volatile PublicCertificate served;

  void start(@Observes @Priority(10) StartupEvent ignored) {
    reload(settings.writer() ? PublicSerials.Source.ORDERED : PublicSerials.Source.IMPORTED);
  }

  /** The store of the served certificate. */
  public Path servedStore() {
    AcmeSettings.Mode mode = settings.writer() ? settings.mode() : AcmeSettings.Mode.PRODUCTION;
    return store(mode);
  }

  /** The store of one mode: {@code <public-dir>/<mode>}. */
  public Path store(AcmeSettings.Mode mode) {
    return settings.publicDir().resolve(mode.name().toLowerCase(Locale.ROOT));
  }

  /** The account key directory of one mode: {@code <public-dir>/acme/<mode>}. */
  public Path account(AcmeSettings.Mode mode) {
    return settings.publicDir().resolve("acme").resolve(mode.name().toLowerCase(Locale.ROOT));
  }

  /** The certificate served now, if any. */
  public Optional<PublicCertificate> current() {
    return Optional.ofNullable(served);
  }

  /**
   * Reads the served store again. A serial not seen before is recorded with {@code source}.
   *
   * @return the certificate now served, if any
   */
  public synchronized Optional<PublicCertificate> reload(PublicSerials.Source source) {
    Optional<PublicCertificate> read;
    try {
      read = PublicCertificate.current(servedStore());
    } catch (Exception unreadable) {
      LOG.errorf(
          "the public certificate in %s cannot be read (%s); the one held stays served",
          servedStore(), unreadable.getMessage());
      return current();
    }
    if (read.isEmpty()) {
      return current();
    }
    PublicCertificate next = read.get();
    PublicCertificate before = served;
    served = next;
    if (before == null || !before.serial().equals(next.serial())) {
      LOG.infof(
          "serving the public certificate %s: %d names, expires %s%s",
          next.serial(), next.names().size(), next.notAfter(), next.staging() ? ", STAGING" : "");
    }
    if (serials.record(next, source)) {
      newSerial(next);
    }
    return current();
  }

  /** Drops the served certificate from memory; for the suite. */
  public synchronized void forget() {
    served = null;
  }

  /** A serial recorded for the first time: CertificateIssued. */
  void newSerial(PublicCertificate certificate) {
    announcer.announce(certificate.serial());
  }
}
