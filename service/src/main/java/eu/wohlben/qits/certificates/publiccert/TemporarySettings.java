package eu.wohlben.qits.certificates.publiccert;

import io.smallrye.config.ConfigMapping;
import io.smallrye.config.WithDefault;
import java.time.Duration;

/**
 * The temporary public certificate's settings (qits-3257, owner design 2026-12-07), under {@code
 * qits.certificates.temporary}. See {@link TemporaryCertificate}.
 */
@ConfigMapping(prefix = "qits.certificates.temporary")
public interface TemporarySettings {

  /**
   * Serve a platform-CA certificate for the desired names while no Let's Encrypt certificate is
   * held. False: A1 answers 503 while none is held, as before.
   */
  @WithDefault("true")
  boolean enabled();

  /**
   * How long one temporary certificate is valid (never past the ACTIVE anchor). A new one is made
   * after two thirds of it.
   */
  @WithDefault("P14D")
  Duration validity();

  /** Make or load it at startup. Off in the suite, which stages it per test. */
  @WithDefault("true")
  boolean atStart();
}
