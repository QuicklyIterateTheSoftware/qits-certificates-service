package eu.wohlben.qits.certificates.publiccert;

import eu.wohlben.qits.ingress.tls.CertificateSource;
import eu.wohlben.qits.ingress.tls.PemPair;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import org.eclipse.microprofile.config.Config;
import org.jboss.logging.Logger;

/**
 * <b>The certificate on this service's own 443 listener, kept current in memory</b> (qits-3258).
 * This service is the source of the public certificate, so it takes a new one from its own store
 * rather than fetching it from itself. It replaces qits-ingress-core's file source.
 *
 * <p>At start it serves the deployer's files ({@code QITS_TLS_CERT_FILE}, {@code
 * QITS_TLS_KEY_FILE}). After that, {@link PublicCertificates} offers each certificate it serves
 * ({@link #offer}), and this source takes it when it:
 *
 * <ul>
 *   <li>has another serial than the one served;
 *   <li>is not a Let's Encrypt staging certificate and has not ended;
 *   <li>covers every name in {@code QITS_SERVED_HOSTS};
 *   <li>is not the temporary (platform CA) one while a certificate that is not temporary is
 *       served. So at a cold boot, where the files may be the edges' Let's Encrypt certificate and
 *       this service makes a temporary one, the 443 listener keeps the files.
 * </ul>
 *
 * <p>A taken certificate is served from the next handshake on: qits-ingress-core reloads its TLS
 * configuration and the separate listener swaps it in. Open connections keep the old one. A
 * certificate this service cannot read never reaches {@link #offer}: {@link PublicCertificates}
 * keeps the held one.
 */
@ApplicationScoped
public class OwnPublicCertificate implements CertificateSource {

  private static final Logger LOG = Logger.getLogger(OwnPublicCertificate.class);

  static final String CERT_FILE = "QITS_TLS_CERT_FILE";

  static final String KEY_FILE = "QITS_TLS_KEY_FILE";

  static final String SERVED_HOSTS = "QITS_SERVED_HOSTS";

  @Inject Config config;

  private final List<Runnable> listeners = new CopyOnWriteArrayList<>();

  /** What the 443 listener serves; null until it first asked. */
  private volatile PemPair pair;

  /** What {@link #pair} is, parsed; null when the deployer's files could not be parsed. */
  private volatile PublicCertificate served;

  @Override
  public synchronized PemPair current() {
    if (pair == null) {
      pair = fromFiles();
      if (served != null) {
        LOG.infof(
            "the 443 listener serves the deployer's certificate %s until this service has a newer"
                + " one",
            served.serial());
      }
    }
    return pair;
  }

  @Override
  public void onChange(Runnable listener) {
    listeners.add(listener);
  }

  /** The certificate served now on 443; empty before the listener asked for one. */
  public Optional<PublicCertificate> served() {
    return Optional.ofNullable(served);
  }

  /**
   * A certificate {@link PublicCertificates} serves now. Taken by the rules above; then the
   * listeners reload the 443 listener, on a thread of their own, so the caller never waits.
   *
   * @return whether it was taken
   */
  public boolean offer(Optional<PublicCertificate> offered) {
    if (offered.isEmpty()) {
      return false;
    }
    PublicCertificate next = offered.get();
    synchronized (this) {
      if (pair == null) {
        return false; // TLS is off, or the listener has not asked yet: the files come first.
      }
      PublicCertificate held = served;
      Optional<String> refused = refusal(held, next, servedHosts(), Instant.now());
      if (refused.isPresent()) {
        LOG.debugf("certificate %s is not taken on 443: %s", next.serial(), refused.get());
        return false;
      }
      served = next;
      pair = new PemPair(next.chainPem(), next.keyPem());
      LOG.infof(
          "the 443 listener takes certificate %s (until %s%s) in place of %s, from the next"
              + " handshake on",
          next.serial(),
          next.notAfter(),
          next.temporary() ? ", temporary" : "",
          held == null ? "the deployer's files" : held.serial());
    }
    if (!listeners.isEmpty()) {
      Thread.ofVirtual()
          .name("qits-certificates-443-reload")
          .start(
              () -> {
                for (Runnable listener : listeners) {
                  try {
                    listener.run();
                  } catch (RuntimeException failed) {
                    LOG.warnf("reloading the 443 listener failed: %s", failed.toString());
                  }
                }
              });
    }
    return true;
  }

  /**
   * Why {@code next} must not replace {@code held}; empty when it may. {@code held} is null while
   * the deployer's files are served unparsed.
   */
  static Optional<String> refusal(
      PublicCertificate held, PublicCertificate next, List<String> hosts, Instant now) {
    if (held != null && next.serial().equals(held.serial())) {
      return Optional.of("it is served already");
    }
    if (next.staging()) {
      return Optional.of("it is a staging certificate");
    }
    if (!next.notAfter().isAfter(now)) {
      return Optional.of("it has ended");
    }
    if (held != null && next.temporary() && !held.temporary()) {
      return Optional.of("it is temporary and " + held.serial() + " is not");
    }
    for (String host : hosts) {
      if (!covers(next.names(), host)) {
        return Optional.of("it does not cover " + host);
      }
    }
    return Optional.empty();
  }

  /** Whether one of {@code names} matches {@code host}; a wildcard matches one label. */
  static boolean covers(List<String> names, String host) {
    String wanted = host.toLowerCase(Locale.ROOT);
    for (String name : names) {
      String candidate = name.toLowerCase(Locale.ROOT);
      if (candidate.equals(wanted)) {
        return true;
      }
      if (candidate.startsWith("*.")) {
        int dot = wanted.indexOf('.');
        if (dot > 0 && wanted.substring(dot + 1).equals(candidate.substring(2))) {
          return true;
        }
      }
    }
    return false;
  }

  private List<String> servedHosts() {
    return config
        .getOptionalValue(SERVED_HOSTS, String.class)
        .map(
            value ->
                java.util.Arrays.stream(value.split(","))
                    .map(String::strip)
                    .filter(host -> !host.isEmpty())
                    .toList())
        .orElse(List.of());
  }

  /**
   * The deployer's pair, as qits-ingress-core's {@code FileCertificateSource} reads it: the text of
   * both files, handed to the listener as it is. The start fails, naming the variables, only when
   * a variable is unset or a file cannot be read, as it does there. A pair this class cannot parse
   * (the files are the deployer's business, not the store's) is still served, with a WARN; then
   * the first certificate this service serves replaces it.
   */
  private PemPair fromFiles() {
    String cert = config.getOptionalValue(CERT_FILE, String.class).orElse(null);
    String key = config.getOptionalValue(KEY_FILE, String.class).orElse(null);
    if (cert == null || key == null) {
      throw new IllegalStateException(
          CERT_FILE + " and " + KEY_FILE + " must both name a file for TLS on 443");
    }
    String chainPem;
    String keyPem;
    try {
      chainPem = Files.readString(Path.of(cert), StandardCharsets.US_ASCII);
      keyPem = Files.readString(Path.of(key), StandardCharsets.US_ASCII);
    } catch (Exception unreadable) {
      throw new IllegalStateException(
          "cannot read the TLS certificate " + cert + " and key " + key + ": " + unreadable,
          unreadable);
    }
    try {
      served = PublicCertificate.ofDeployerFiles(chainPem, keyPem);
    } catch (Exception unparsed) {
      served = null;
      LOG.warnf(
          "the deployer's certificate %s and key %s are served as they are, but cannot be read"
              + " here (%s); the first certificate this service serves replaces them",
          cert, key, unparsed.toString());
    }
    return new PemPair(chainPem, keyPem);
  }
}
