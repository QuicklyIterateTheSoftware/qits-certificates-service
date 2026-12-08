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
 * current one, from seven days before that serial's {@code notAfter} until the holder acknowledges a
 * newer serial or the serial expires. The daily repeat covers a lost event; A2's holder list shows
 * who lags.
 *
 * <p>A holder of a TEMPORARY serial (platform CA) that is not current is warned at once, not from
 * seven days before its {@code notAfter}: that is how the swap to the Let's Encrypt certificate
 * reaches holders whose served names the temporary one already covered. {@link PublicCertificates}
 * runs a pass right at the swap.
 *
 * <p>It logs an ERROR when the current certificate itself expires within seven days: then no newer
 * serial exists for anyone to move to. While the temporary one is current it logs a WARN instead.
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
    if (current.temporary()) {
      LOG.warnf(
          "The public certificate served is the TEMPORARY %s (platform CA, until %s): no Let's"
              + " Encrypt certificate is held yet. Browsers and clients outside the platform refuse"
              + " it.",
          current.serial(),
          current.notAfter());
    } else if (!now.isBefore(current.notAfter().minus(WARNING))) {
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
      // A temporary serial warns from the moment it is not current: its successor is either a
      // Let's Encrypt certificate, which every holder should take now, or a temporary one made
      // because this one is past two thirds of its short life.
      Instant from = held == null || held.temporary() ? now : held.notAfter().minus(WARNING);
      if (held == null || now.isBefore(from) || !now.isBefore(held.notAfter())) {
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
