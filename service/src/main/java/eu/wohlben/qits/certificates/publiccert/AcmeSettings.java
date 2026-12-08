package eu.wohlben.qits.certificates.publiccert;

import io.smallrye.config.ConfigMapping;
import io.smallrye.config.WithDefault;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;

/**
 * The public certificate's settings (qits-3257), under {@code qits.certificates.acme}.
 *
 * <p><b>Two modes.</b> {@link #writer()} false is FOLLOWER mode, the default: the service imports
 * the certificate and account key the edges hold ({@link #importDir()}), serves exactly that, and
 * orders nothing in production. Its only order is the staging proof ({@link #stagingProof()}).
 * {@link #writer()} true is WRITER mode (cutover C2): it orders from the {@link #mode()} directory
 * and stops importing.
 */
@ConfigMapping(prefix = "qits.certificates.acme")
public interface AcmeSettings {

  /** The Let's Encrypt directory a writer orders from. OFF orders nothing. */
  enum Mode {
    OFF,
    STAGING,
    PRODUCTION
  }

  /** False: follower mode. Only cutover C2 sets this to true. */
  @WithDefault("false")
  boolean writer();

  /**
   * The directory a writer orders from. STAGING by default, so turning {@link #writer()} on alone
   * still never calls production; C2 sets both.
   */
  @WithDefault("staging")
  Mode mode();

  /**
   * In follower mode: order once from the STAGING directory when the desired names change, into
   * {@code <public-dir>/staging}. That certificate is never served. It proves the egress route,
   * the TXT writes, propagation and the order before the writer moves here.
   */
  @WithDefault("true")
  boolean stagingProof();

  /** Run the first reconcile one debounce after startup. Off in the suite. */
  @WithDefault("true")
  boolean reconcileAtStart();

  /** The ACME account e-mail for a new account. Absent: {@code hostmaster@<domain>}. */
  Optional<String> email();

  /**
   * The base of Hetzner's RRSet API, ending in {@code /v1/}: the qits-egress gateway's {@code
   * hetzner} route (grant in {@code .config/qits/egress.yml}), called with this service's own
   * {@code qits} bearer. Not the 8082 TLS listener: qits-egress gets its 8082 certificate from this
   * service, so that would be a circle.
   */
  @WithDefault("http://${QITS_ENVIRONMENT:dev}-qits-egress:8081/hetzner/v1/")
  String hetznerApiUrl();

  /**
   * The Hetzner token as a secret file, for a direct call to {@code https://api.hetzner.cloud/v1/}
   * (a seed start, with {@link #hetznerApiUrl()} set to match). Absent on a deployed service.
   */
  Optional<Path> hetznerTokenFile();

  /**
   * Names beyond the derived wildcard set, whole or relative to the domain ({@code
   * QITS_CERTIFICATES_ACME_ADDITIONAL_NAMES}). See {@code CertificateNames}.
   */
  Optional<List<String>> additionalNames();

  /** The environment labels, a tier under each project that supports environments. */
  @WithDefault("${QITS_ENVIRONMENT:dev}")
  List<String> environments();

  /** How long a requested reconcile waits for more project frames before it orders. */
  @WithDefault("PT30S")
  Duration reconcileDebounce();

  /**
   * Where the public certificates live: {@code <dir>/<mode>/{versions/<gen>,current}} and {@code
   * <dir>/acme/<mode>/account.key}.
   */
  @WithDefault("/work/ca/public")
  Path publicDir();

  /**
   * The edges' certificate volume, read-only, in follower mode: {@code current/lets-encrypt.{crt,key}}
   * and {@code acme/production/account.key}. Absent: nothing is imported.
   */
  Optional<Path> importDir();

  /**
   * Where to write the served certificate as {@code current/tls.{crt,key}} ({@link SeedExport}).
   * Set only by the bootstrap's seed stack, for its seed registry (qits-3273). Absent: nothing is
   * written.
   */
  Optional<Path> exportDir();

  /** A certificate whose expiry is nearer than this is due. */
  @WithDefault("30d")
  Duration renewBefore();

  /** How long an order waits for its TXT records to reach Hetzner's name servers. */
  @WithDefault("10m")
  Duration dnsTimeout();
}
