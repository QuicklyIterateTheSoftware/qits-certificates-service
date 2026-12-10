package eu.wohlben.qits.certificates.publiccert;

import io.quarkus.runtime.StartupEvent;
import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;

/**
 * Refuses the start on a setting that asks for follower mode (qits-3257 cleanup). A missing
 * {@code QITS_CERTIFICATES_ACME_MODE} is refused by the configuration itself ({@link
 * AcmeSettings#mode()} has no default).
 */
@ApplicationScoped
public class AcmeStartCheck {

  @Inject AcmeSettings settings;

  void start(@Observes @Priority(1) StartupEvent ignored) {
    check(settings);
  }

  public static void check(AcmeSettings settings) {
    if (settings.writer().isPresent() && !settings.writer().get()) {
      throw new IllegalStateException(
          "QITS_CERTIFICATES_ACME_WRITER=false asks for follower mode, which is gone: this service"
              + " is the only writer of the public certificate. Remove the setting, or set"
              + " QITS_CERTIFICATES_ACME_MODE=off to order nothing.");
    }
  }
}
