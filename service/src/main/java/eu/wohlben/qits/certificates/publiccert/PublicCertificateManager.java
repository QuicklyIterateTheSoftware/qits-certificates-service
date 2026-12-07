package eu.wohlben.qits.certificates.publiccert;

import eu.wohlben.qits.certificates.acme.CertificateNames;
import io.quarkus.runtime.StartupEvent;
import io.quarkus.scheduler.Scheduled;
import io.quarkus.scheduler.Scheduled.ConcurrentExecution;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

/**
 * Reconciles the public certificate (ported from qits-edge's {@code EdgeCertificateManager}).
 * Runs one debounce after startup, every 12 hours, and one debounce after a project is created.
 *
 * <p><b>Follower mode</b> (the default): it orders nothing in production. It logs whether a writer
 * would order ({@code would order: yes|no}) against the served certificate, and runs the staging
 * proof: when the staging store does not carry the desired names, one order from the STAGING
 * directory into {@code <public-dir>/staging}, never served.
 *
 * <p><b>Writer mode</b> (cutover C2): it orders from {@link AcmeSettings#mode()} when the served
 * certificate is missing, lacks a desired name, expires within {@link AcmeSettings#renewBefore()},
 * or is a staging certificate while the mode is production. Every order holds the database lease
 * and reads the decision again under it.
 *
 * <p>Both modes decide on the TRUSTED certificate only ({@link PublicCertificates#trusted()}): the
 * temporary platform-CA certificate never counts as current, so a writer orders while only that one
 * is served.
 */
@ApplicationScoped
public class PublicCertificateManager {

  private static final Logger LOG = Logger.getLogger(PublicCertificateManager.class);

  /** Where the name count is close enough to Let's Encrypt's ceiling to warn. */
  private static final int NAMES_WARNING_THRESHOLD = 90;

  /** The shortest wait before a request that lost to a running reconcile asks again. */
  static final Duration RE_ARM_FLOOR = Duration.ofSeconds(1);

  /** How long one order holds the lease: an order's DNS waits, with room. */
  static final Duration ACME_LEASE = Duration.ofMinutes(30);

  @Inject AcmeSettings settings;

  @Inject CertificateProjects projects;

  @Inject PublicCertificates certificates;

  @Inject AcmeLease lease;

  @Inject AcmeOrders orders;

  @Inject TemporaryCertificate temporary;

  @Inject Clock clock;

  @ConfigProperty(name = "qits.certificates.domain")
  Optional<String> domain;

  private final AtomicBoolean running = new AtomicBoolean();
  private final AtomicBoolean pending = new AtomicBoolean();

  /** What one reconcile decided, for the log and the suite. */
  public enum Outcome {
    OFF,
    BUSY,
    CURRENT,
    ORDERED,
    WOULD_ORDER,
    FAILED
  }

  void start(@Observes StartupEvent ignored) {
    if (settings.reconcileAtStart()) {
      requestReconcile();
    }
  }

  /**
   * Asks for a reconcile after the debounce, because the desired names may have grown. Never runs
   * inline: the caller may be the event delivery thread. At most one request is outstanding; one
   * that loses to a running reconcile asks again.
   */
  public void requestReconcile() {
    if (!pending.compareAndSet(false, true)) {
      return;
    }
    schedule(settings.reconcileDebounce());
  }

  private void schedule(Duration delay) {
    CompletableFuture.runAsync(
        () -> {
          pending.set(false);
          if (reconcileSafely() != Outcome.BUSY || !pending.compareAndSet(false, true)) {
            return;
          }
          LOG.infof(
              "a certificate reconcile lost to one already running; asking again in %s",
              reArmDelay());
          schedule(reArmDelay());
        },
        CompletableFuture.delayedExecutor(delay.toMillis(), TimeUnit.MILLISECONDS));
  }

  Duration reArmDelay() {
    Duration debounce = settings.reconcileDebounce();
    return debounce.compareTo(RE_ARM_FLOOR) < 0 ? RE_ARM_FLOOR : debounce;
  }

  @Scheduled(
      every = "12h",
      delayed = "12h",
      concurrentExecution = ConcurrentExecution.SKIP,
      identity = "public-certificate-reconcile")
  void scheduledReconcile() {
    reconcileSafely();
  }

  /** One reconcile; never throws. */
  public Outcome reconcileSafely() {
    if (!running.compareAndSet(false, true)) {
      return Outcome.BUSY;
    }
    try {
      // The desired names may have grown: a temporary certificate in use follows them. The first
      // one is made at startup, hourly or by A1 (TemporaryCertificate), not here.
      if (certificates.trusted().isEmpty() && certificates.temporary().isPresent()) {
        temporary.ensureSafely();
      }
      return settings.writer() ? writer() : follower();
    } catch (Exception failure) {
      LOG.error("the public certificate reconcile failed; the served certificate stays", failure);
      return Outcome.FAILED;
    } finally {
      running.set(false);
    }
  }

  /** The names the certificate must carry now. */
  public Set<String> desiredNames() {
    String zone = domain.map(String::strip).orElse("");
    if (zone.isEmpty()) {
      throw new IllegalStateException("no domain: set QITS_DOMAIN");
    }
    java.util.Map<String, Boolean> known = projects.projects();
    CertificateNames.Names derived =
        CertificateNames.capped(
            zone,
            settings.environments(),
            known,
            settings.additionalNames().orElseGet(List::of),
            List.of(CertificateProjects.PLATFORM));
    if (!derived.droppedProjects().isEmpty()) {
      // ERROR on every reconcile while anything is dropped: those hosts fail the TLS handshake.
      List<String> tiers =
          derived.droppedProjects().stream()
              .flatMap(
                  slug ->
                      CertificateNames.tiersOf(
                              zone, slug, known.getOrDefault(slug, true), settings.environments())
                          .stream())
              .toList();
      LOG.errorf(
          "The public certificate cannot carry every project: %d project(s), the newest, are left"
              + " off it to stay inside Let's Encrypt's %d names, and their hosts will fail the TLS"
              + " handshake. Dropped projects: %s. Dropped names: %s.",
          derived.droppedProjects().size(),
          CertificateNames.MAX_SANS,
          String.join(", ", derived.droppedProjects()),
          String.join(", ", tiers));
    }
    if (derived.names().size() > NAMES_WARNING_THRESHOLD) {
      LOG.warnf(
          "The public certificate is at %d of the %d names Let's Encrypt issues per certificate.",
          derived.names().size(), CertificateNames.MAX_SANS);
    }
    return derived.names();
  }

  private Outcome follower() throws Exception {
    Set<String> desired = desiredNames();
    Optional<String> reason =
        dueReason(certificates.trusted(), desired, AcmeSettings.Mode.PRODUCTION);
    LOG.infof(
        "follower mode: would order: %s%s",
        reason.isPresent() ? "yes" : "no",
        reason.map(r -> " (" + r + ")").orElse(" (the served certificate carries all "
            + desired.size() + " names)"));
    if (!settings.stagingProof()) {
      return reason.isPresent() ? Outcome.WOULD_ORDER : Outcome.CURRENT;
    }
    Path staging = certificates.store(AcmeSettings.Mode.STAGING);
    Optional<String> proofDue =
        dueReason(PublicCertificate.current(staging), desired, AcmeSettings.Mode.STAGING);
    if (proofDue.isEmpty()) {
      LOG.debug("the staging proof carries the desired names");
      return reason.isPresent() ? Outcome.WOULD_ORDER : Outcome.CURRENT;
    }
    boolean ordered =
        orderOnce(
            () -> dueReason(PublicCertificate.current(staging), desired, AcmeSettings.Mode.STAGING)
                .isPresent(),
            () -> {
              orders.order(
                  AcmeSettings.Mode.STAGING,
                  desired,
                  staging,
                  certificates.account(AcmeSettings.Mode.STAGING));
              LOG.infof(
                  "staging proof: installed a staging certificate for %d names in %s, ordered"
                      + " because: %s. It is never served.",
                  desired.size(), staging, proofDue.get());
            });
    return ordered ? Outcome.ORDERED : (reason.isPresent() ? Outcome.WOULD_ORDER : Outcome.CURRENT);
  }

  private Outcome writer() throws Exception {
    AcmeSettings.Mode mode = settings.mode();
    if (mode == AcmeSettings.Mode.OFF) {
      return Outcome.OFF;
    }
    Set<String> desired = desiredNames();
    Optional<String> reason = dueReason(certificates.trusted(), desired, mode);
    if (reason.isEmpty()) {
      LOG.infof(
          "the public certificate is current: %s, %d names, expires %s",
          mode, desired.size(), certificates.trusted().orElseThrow().notAfter());
      return Outcome.CURRENT;
    }
    boolean ordered =
        orderOnce(
            () -> dueReason(certificates.reload(PublicSerials.Source.ORDERED), desired, mode)
                .isPresent(),
            () -> {
              orders.order(mode, desired, certificates.servedStore(), certificates.account(mode));
              LOG.infof(
                  "ordered a new %s public certificate for %d names (%s)",
                  mode, desired.size(), reason.get());
              certificates.reload(PublicSerials.Source.ORDERED);
            });
    return ordered ? Outcome.ORDERED : Outcome.CURRENT;
  }

  interface Decision {
    boolean stillDue() throws Exception;
  }

  interface Order {
    void place() throws Exception;
  }

  /** Places {@code order} under the lease if {@code decision} still says so once it is held. */
  private boolean orderOnce(Decision decision, Order order) throws Exception {
    if (!lease.acquire(ACME_LEASE)) {
      LOG.info("another task holds the ACME lease");
      return false;
    }
    try {
      if (!decision.stillDue()) {
        LOG.info("the certificate became current while this task waited for the lease");
        return false;
      }
      order.place();
      return true;
    } finally {
      lease.release();
    }
  }

  /**
   * Why {@code current} is due for {@code mode}, or empty when it is not.
   *
   * <p>A production certificate is kept while the mode is staging.
   */
  Optional<String> dueReason(
      Optional<PublicCertificate> current, Set<String> desired, AcmeSettings.Mode mode) {
    if (current.isEmpty()) {
      return Optional.of("no certificate");
    }
    PublicCertificate held = current.get();
    if (mode == AcmeSettings.Mode.STAGING && !held.staging()) {
      // A production certificate in a staging store is kept: it is never worse.
      return Optional.empty();
    }
    if (!held.covers(desired)) {
      List<String> missing = desired.stream().filter(n -> !held.names().contains(n)).toList();
      return Optional.of("missing " + missing.size() + " name(s): " + String.join(", ", missing));
    }
    if (held.notAfter().isBefore(clock.instant().plus(settings.renewBefore()))) {
      return Optional.of("expires " + held.notAfter());
    }
    if (mode == AcmeSettings.Mode.PRODUCTION && held.staging()) {
      return Optional.of("a staging certificate while the mode is production");
    }
    return Optional.empty();
  }
}
