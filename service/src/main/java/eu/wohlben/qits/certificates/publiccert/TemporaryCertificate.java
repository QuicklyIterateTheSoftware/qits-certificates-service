package eu.wohlben.qits.certificates.publiccert;

import eu.wohlben.qits.certificates.acme.PemCertificateStore;
import eu.wohlben.qits.certificates.control.AnchorStoreException;
import eu.wohlben.qits.certificates.control.Leaves;
import eu.wohlben.qits.certificates.control.NoActiveAnchor;
import io.quarkus.runtime.StartupEvent;
import io.quarkus.scheduler.Scheduled;
import io.quarkus.scheduler.Scheduled.ConcurrentExecution;
import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.jboss.logging.Logger;

/**
 * The temporary public certificate (qits-3257, owner design 2026-12-07): until a Let's Encrypt
 * certificate is held, this service serves a certificate for the same desired names, signed by the
 * platform CA it runs. So A1 never answers "none" once an anchor is ACTIVE, and a cold boot needs
 * no edge to order a certificate first.
 *
 * <p><b>Who accepts it.</b> Every platform service and the CLI trust the platform anchors
 * (qits-trust-core, the Go {@code trust} package). Browsers, phones, git and docker clients outside
 * the platform, and the node's own dockerd do not.
 *
 * <p><b>What it never is.</b> It lives in its own store, {@code <public-dir>/temporary}, never in
 * the store of the Let's Encrypt certificate, and the renewal decision never reads it ({@link
 * PublicCertificates#trusted()}). Once a trusted certificate is held it is not served again.
 *
 * <p><b>When a new one is made</b>: none is held, a desired name is missing, or it is past two
 * thirds of its life. Asked at startup (after the first anchor and, in follower mode, after one
 * import), every hour, on each reconcile, and by A1 when nothing is held.
 */
@ApplicationScoped
public class TemporaryCertificate {

  private static final Logger LOG = Logger.getLogger(TemporaryCertificate.class);

  @Inject TemporarySettings settings;

  @Inject AcmeSettings acme;

  @Inject PublicCertificates certificates;

  @Inject PublicCertificateManager manager;

  @Inject EdgeImport importer;

  @Inject Leaves leaves;

  @Inject Clock clock;

  @Inject eu.wohlben.qits.certificates.control.Entropy entropy;

  /**
   * After AnchorRotation's first anchor (default priority) and the own 8443 leaf. In follower mode
   * one import runs first, so a service that can take the edges' certificate never serves a
   * temporary one, not even for the minute before the first scheduled import.
   */
  void start(
      @Observes @Priority(jakarta.interceptor.Interceptor.Priority.APPLICATION + 700)
          StartupEvent ignored) {
    if (settings.atStart()) {
      firstStart();
    }
  }

  /** The startup run: one import first in follower mode, then {@link #ensureSafely()}. */
  void firstStart() {
    if (!acme.writer() && acme.importDir().isPresent()) {
      try {
        importer.importOnce();
      } catch (Exception failure) {
        LOG.warnf("the first import of the edges' certificate failed: %s", failure.getMessage());
      }
    }
    ensureSafely();
  }

  @Scheduled(
      every = "1h",
      concurrentExecution = ConcurrentExecution.SKIP,
      identity = "temporary-public-certificate")
  void scheduled() {
    ensureSafely();
  }

  /** {@link #ensure()}, never throwing. */
  public Optional<PublicCertificate> ensureSafely() {
    try {
      return ensure();
    } catch (NoActiveAnchor | AnchorStoreException none) {
      LOG.warnf("no temporary public certificate can be made yet: %s", none.getMessage());
    } catch (Exception failure) {
      LOG.errorf("the temporary public certificate could not be made: %s", failure.toString());
    }
    return certificates.current();
  }

  /**
   * Makes a new temporary certificate when one is due and no trusted one is held.
   *
   * @return the certificate served now, if any
   */
  public synchronized Optional<PublicCertificate> ensure() throws Exception {
    if (!settings.enabled() || certificates.trusted().isPresent()) {
      return certificates.current();
    }
    PublicCertificate held =
        certificates.temporary().or(certificates::reloadTemporary).orElse(null);
    Set<String> desired = manager.desiredNames();
    Optional<String> reason = due(held, desired);
    if (reason.isEmpty()) {
      return certificates.current();
    }
    // Bouncy Castle's EC key, as an ACME order's: the store writes it as a key pair, which the
    // JDK's own EC key would not carry. The randomness is the leaves' (Entropy).
    java.security.KeyPairGenerator generator = java.security.KeyPairGenerator.getInstance("EC", "BC");
    generator.initialize(
        new java.security.spec.ECGenParameterSpec("secp256r1"), entropy.secureRandom());
    KeyPair pair = generator.generateKeyPair();
    Leaves.Leaf leaf =
        leaves.issueTemporaryPublic(List.copyOf(desired), pair.getPublic(), settings.validity());
    new PemCertificateStore(certificates.temporaryStore())
        .install(pair, leaf.chainPem(), clock.instant());
    LOG.infof(
        "made a temporary public certificate %s for %d names, valid until %s, signed by the"
            + " platform CA (%s)",
        leaf.serial(), desired.size(), leaf.notAfter(), reason.get());
    certificates.reloadTemporary();
    return certificates.current();
  }

  /** Why a new temporary certificate is due, or empty. */
  Optional<String> due(PublicCertificate held, Set<String> desired) {
    if (held == null) {
      return Optional.of("none held");
    }
    if (!held.covers(desired)) {
      long missing = desired.stream().filter(n -> !held.names().contains(n)).count();
      return Optional.of("missing " + missing + " name(s)");
    }
    Instant renewAt = renewAt(held);
    if (!clock.instant().isBefore(renewAt)) {
      return Optional.of("past two thirds of its life at " + renewAt);
    }
    return Optional.empty();
  }

  /** Two thirds into its life. */
  static Instant renewAt(PublicCertificate held) {
    Duration life = Duration.between(held.notBefore(), held.notAfter());
    return held.notBefore().plus(life.multipliedBy(2).dividedBy(3));
  }
}
