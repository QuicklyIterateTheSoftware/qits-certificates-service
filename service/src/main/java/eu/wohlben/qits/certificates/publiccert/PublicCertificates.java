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
 * The public certificate this service serves, held in memory and read from its stores.
 *
 * <p><b>Two certificates, one served.</b> The TRUSTED one is the Let's Encrypt certificate in the
 * served store: {@code <public-dir>/production} in follower mode (the imports land there) and
 * {@code <public-dir>/<mode>} in writer mode. The TEMPORARY one (owner design 2026-12-07) is signed
 * by the platform CA and lives in its own store, {@code <public-dir>/temporary}; {@link
 * TemporaryCertificate} makes it. A trusted certificate is always served when one is held; the
 * temporary one only while none is. The staging proof's store is never served.
 *
 * <p>The renewal decision reads {@link #trusted()} only, so the temporary certificate never counts
 * as current.
 */
@ApplicationScoped
public class PublicCertificates {

  private static final Logger LOG = Logger.getLogger(PublicCertificates.class);

  /** The temporary certificate's store under the public directory. */
  static final String TEMPORARY_STORE = "temporary";

  @Inject AcmeSettings settings;

  @Inject PublicSerials serials;

  @Inject IssuedAnnouncer announcer;

  @Inject ExpiringHolders expiring;

  @Inject SeedExport export;

  /** The 443 listener's certificate, which takes each one served here (qits-3258). */
  @Inject OwnPublicCertificate own;

  private volatile PublicCertificate trusted;

  private volatile PublicCertificate temporary;

  void start(@Observes @Priority(10) StartupEvent ignored) {
    reload(settings.writer() ? PublicSerials.Source.ORDERED : PublicSerials.Source.IMPORTED);
    reloadTemporary();
  }

  /** The store of the trusted certificate. */
  public Path servedStore() {
    AcmeSettings.Mode mode = settings.writer() ? settings.mode() : AcmeSettings.Mode.PRODUCTION;
    return store(mode);
  }

  /** The store of one mode: {@code <public-dir>/<mode>}. */
  public Path store(AcmeSettings.Mode mode) {
    return settings.publicDir().resolve(mode.name().toLowerCase(Locale.ROOT));
  }

  /** The temporary certificate's store: {@code <public-dir>/temporary}. Never the served store. */
  public Path temporaryStore() {
    return settings.publicDir().resolve(TEMPORARY_STORE);
  }

  /** The account key directory of one mode: {@code <public-dir>/acme/<mode>}. */
  public Path account(AcmeSettings.Mode mode) {
    return settings.publicDir().resolve("acme").resolve(mode.name().toLowerCase(Locale.ROOT));
  }

  /** The certificate served now: the trusted one, else the temporary one, if any. */
  public Optional<PublicCertificate> current() {
    PublicCertificate held = trusted;
    return Optional.ofNullable(held != null ? held : temporary);
  }

  /** The Let's Encrypt certificate held, if any. The renewal decision reads only this. */
  public Optional<PublicCertificate> trusted() {
    return Optional.ofNullable(trusted);
  }

  /** The temporary certificate held, if any; served only while {@link #trusted()} is empty. */
  public Optional<PublicCertificate> temporary() {
    return Optional.ofNullable(temporary);
  }

  /**
   * Reads the served store again. A serial not seen before is recorded with {@code source}.
   *
   * @return the trusted certificate now held, if any
   */
  public Optional<PublicCertificate> reload(PublicSerials.Source source) {
    PublicCertificate replaced;
    synchronized (this) {
      Optional<PublicCertificate> read;
      try {
        read = PublicCertificate.current(servedStore());
      } catch (Exception unreadable) {
        LOG.errorf(
            "the public certificate in %s cannot be read (%s); the one held stays served",
            servedStore(), unreadable.getMessage());
        return trusted();
      }
      if (read.isEmpty()) {
        return trusted();
      }
      PublicCertificate next = read.get();
      if (next.temporary()) {
        // Never possible through this service's own writes; a hand-copied file would be refused.
        LOG.errorf(
            "the served store %s holds a platform-CA certificate %s; it is not served as the"
                + " Let's Encrypt certificate",
            servedStore(), next.serial());
        return trusted();
      }
      PublicCertificate before = current().orElse(null);
      trusted = next;
      replaced = before != null && before.temporary() ? before : null;
      if (before == null || !before.serial().equals(next.serial())) {
        LOG.infof(
            "serving the public certificate %s: %d names, expires %s%s",
            next.serial(), next.names().size(), next.notAfter(), next.staging() ? ", STAGING" : "");
      }
      if (replaced != null) {
        LOG.infof(
            "the temporary certificate %s (platform CA) is replaced by the Let's Encrypt"
                + " certificate %s; holders of %s are told by CertificateIssued and"
                + " CertificateExpiring",
            replaced.serial(), next.serial(), replaced.serial());
      }
      if (serials.record(next, source)) {
        newSerial(next);
      }
    }
    if (replaced != null) {
      tellTemporaryHolders();
    }
    export.export(current());
    own.offer(current());
    return trusted();
  }

  /**
   * Reads the temporary store again and holds what it carries. A serial not seen before is
   * recorded (source {@link PublicSerials.Source#ORDERED}: this service made it) and announced, but
   * only while no trusted certificate is held; otherwise it is not served at all.
   *
   * @return the temporary certificate now held, if any
   */
  public synchronized Optional<PublicCertificate> reloadTemporary() {
    Optional<PublicCertificate> held = readTemporary();
    export.export(current());
    own.offer(current());
    return held;
  }

  private Optional<PublicCertificate> readTemporary() {
    Optional<PublicCertificate> read;
    try {
      read = PublicCertificate.current(temporaryStore());
    } catch (Exception unreadable) {
      LOG.errorf(
          "the temporary certificate in %s cannot be read (%s)",
          temporaryStore(), unreadable.getMessage());
      return temporary();
    }
    if (read.isEmpty() || !read.get().temporary()) {
      return temporary();
    }
    PublicCertificate next = read.get();
    PublicCertificate before = temporary;
    temporary = next;
    if (trusted != null) {
      return temporary();
    }
    if (before == null || !before.serial().equals(next.serial())) {
      LOG.warnf(
          "serving the TEMPORARY public certificate %s (platform CA, not publicly trusted): %d"
              + " names, expires %s. Browsers, phones and clients outside the platform refuse it"
              + " until a Let's Encrypt certificate is held.",
          next.serial(), next.names().size(), next.notAfter());
    }
    if (serials.record(next, PublicSerials.Source.ORDERED)) {
      newSerial(next);
    }
    return temporary();
  }

  /** Drops both certificates from memory; for the suite. */
  public synchronized void forget() {
    trusted = null;
    temporary = null;
    export.forget();
  }

  /** A serial recorded for the first time: CertificateIssued. */
  void newSerial(PublicCertificate certificate) {
    announcer.announce(certificate.serial());
  }

  /** The swap: holders of the temporary serial get CertificateExpiring now, not at 06:00. */
  private void tellTemporaryHolders() {
    try {
      expiring.pass();
    } catch (RuntimeException failure) {
      LOG.warnf(
          "telling the temporary certificate's holders failed (%s); the daily pass tries again",
          failure.toString());
    }
  }
}
