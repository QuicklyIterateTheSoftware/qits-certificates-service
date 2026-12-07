package eu.wohlben.qits.certificates.publiccert;

import eu.wohlben.qits.certificates.events.CertificateIssued;
import eu.wohlben.qits.eventstream.QitsEventBus;
import eu.wohlben.qits.id.Ids;
import io.quarkus.runtime.StartupEvent;
import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import java.time.Clock;
import java.util.List;
import org.jboss.logging.Logger;

/**
 * Publishes {@link CertificateIssued} once per new serial. The bus delivers inline or writes the
 * outbox, so once {@code publish} returns the event is not lost; the serial is then marked
 * announced. A serial recorded but not announced (a crash between the two) is announced at the
 * next start.
 */
@ApplicationScoped
public class IssuedAnnouncer {

  private static final Logger LOG = Logger.getLogger(IssuedAnnouncer.class);

  @Inject PublicSerials serials;

  @Inject QitsEventBus bus;

  @Inject Clock clock;

  /** After the served certificate is loaded (PublicCertificates, priority 10). */
  void start(@Observes @Priority(20) StartupEvent ignored) {
    for (PublicSerials.Recorded recorded : serials.unannounced()) {
      announce(recorded.serial());
    }
  }

  /** Publishes the event of {@code serial}, if it is recorded and not yet announced. */
  public synchronized void announce(String serial) {
    PublicSerials.Recorded recorded = serials.find(serial).orElse(null);
    if (recorded == null || recorded.announced()) {
      return;
    }
    CertificateIssued event = event(recorded, serials.previous(serial).orElse(null));
    bus.publish(event);
    serials.announced(serial);
    LOG.infof(
        "announced CertificateIssued %s for serial %s (%s%s, +%d -%d names)",
        event.eventId(),
        serial,
        recorded.source(),
        recorded.temporary() ? ", TEMPORARY" : "",
        event.addedNames().size(),
        event.removedNames().size());
  }

  /** The event of {@code recorded}, against {@code previous} (null for the first serial). */
  CertificateIssued event(PublicSerials.Recorded recorded, PublicSerials.Recorded previous) {
    List<String> before = previous == null ? List.of() : previous.names();
    return new CertificateIssued(
        Ids.newId(),
        "public",
        recorded.serial(),
        previous == null ? null : previous.serial(),
        recorded.names(),
        recorded.names().stream().filter(n -> !before.contains(n)).toList(),
        before.stream().filter(n -> !recorded.names().contains(n)).toList(),
        recorded.notBefore(),
        recorded.notAfter(),
        recorded.staging(),
        recorded.source().name(),
        clock.instant(),
        recorded.temporary());
  }
}
