package eu.wohlben.qits.certificates.publiccert;

import eu.wohlben.qits.certificates.events.CertificateExpiring;
import eu.wohlben.qits.eventstream.QitsEventBus;
import eu.wohlben.qits.id.Ids;
import io.quarkus.scheduler.Scheduled;
import io.quarkus.scheduler.Scheduled.ConcurrentExecution;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import org.jboss.logging.Logger;

/**
 * The daily pass of qits-3258: one {@link CertificateExpiring} per holder whose serial is not the
 * current one, from seven days before that serial's {@code notAfter} until the holder fetches a
 * newer serial or the serial expires. The daily repeat covers a lost event; A2's holder list shows
 * who lags.
 *
 * <p>It logs an ERROR when the current certificate itself expires within seven days: then no newer
 * serial exists for anyone to move to.
 */
@ApplicationScoped
public class ExpiringHolders {

  /** How long before a serial's {@code notAfter} its holders are warned. */
  public static final Duration WARNING = Duration.ofDays(7);

  private static final Logger LOG = Logger.getLogger(ExpiringHolders.class);

  @Inject PublicCertificates certificates;

  @Inject PublicSerials serials;

  @Inject Holders holders;

  @Inject QitsEventBus bus;

  @Inject Clock clock;

  @Scheduled(
      cron = "0 0 6 * * ?",
      concurrentExecution = ConcurrentExecution.SKIP,
      identity = "public-certificate-expiring")
  void daily() {
    try {
      pass();
    } catch (RuntimeException failure) {
      LOG.errorf("the daily CertificateExpiring pass failed: %s", failure.toString());
    }
  }

  /** One pass; returns what it published. */
  public List<CertificateExpiring> pass() {
    Instant now = clock.instant();
    PublicCertificate current = certificates.current().orElse(null);
    if (current == null) {
      return List.of();
    }
    if (!now.isBefore(current.notAfter().minus(WARNING))) {
      LOG.errorf(
          "The public certificate %s expires at %s and no newer serial exists. Check the edges'"
              + " renewal (follower mode) or this service's orders (writer mode).",
          current.serial(),
          current.notAfter());
    }
    List<CertificateExpiring> published = new ArrayList<>();
    for (Holders.Holder holder : holders.all()) {
      if (holder.serial().equals(current.serial())) {
        continue;
      }
      PublicSerials.Recorded held = serials.find(holder.serial()).orElse(null);
      if (held == null
          || now.isBefore(held.notAfter().minus(WARNING))
          || !now.isBefore(held.notAfter())) {
        continue;
      }
      CertificateExpiring event =
          new CertificateExpiring(
              Ids.newId(),
              "public",
              holder.holder(),
              holder.serial(),
              held.notAfter(),
              current.serial(),
              now);
      bus.publish(event);
      published.add(event);
      LOG.warnf(
          "%s still holds the public certificate %s, which expires at %s; the current serial is %s",
          holder.holder(),
          holder.serial(),
          held.notAfter(),
          current.serial());
    }
    return published;
  }
}
