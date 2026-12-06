package eu.wohlben.qits.certificates.tls;

import eu.wohlben.qits.certificates.control.AnchorStoreException;
import eu.wohlben.qits.certificates.control.Leaves;
import eu.wohlben.qits.certificates.control.NoActiveAnchor;
import io.quarkus.runtime.StartupEvent;
import io.quarkus.scheduler.Scheduled;
import io.quarkus.scheduler.Scheduled.ConcurrentExecution;
import io.quarkus.tls.BaseTlsConfiguration;
import io.quarkus.tls.TlsConfigurationRegistry;
import io.vertx.core.net.KeyCertOptions;
import io.vertx.core.net.SSLOptions;
import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import java.net.Socket;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedKeyManager;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

/**
 * The 8443 listener's server certificate (qits-3257): a platform-CA leaf this service issues to
 * itself for its wire alias {@code <env>-qits-certificates}, so consumers verify it with the
 * platform anchors. The key never leaves memory.
 *
 * <p>It is registered as the TLS configuration {@value #TLS_CONFIGURATION}, which {@code
 * quarkus.http.tls-configuration-name} names. The key manager answers every handshake from the
 * leaf held now, so a renewal needs no restart. A new leaf is issued at startup, whenever none is
 * held (no ACTIVE anchor yet), and after two thirds of its life.
 */
@ApplicationScoped
public class OwnServerCertificate {

  /** The TLS configuration the HTTP server's 8443 listener uses. */
  public static final String TLS_CONFIGURATION = "qits-certificates-server";

  private static final Logger LOG = Logger.getLogger(OwnServerCertificate.class);

  /** One issued leaf with its key. */
  record Held(X509Certificate[] chain, PrivateKey key, String serial, Instant renewAt) {}

  @Inject Leaves leaves;

  @Inject Clock clock;

  @Inject TlsConfigurationRegistry registry;

  @ConfigProperty(name = "qits.certificates.environment")
  String environment;

  private final SwappingKeyManager keyManager = new SwappingKeyManager();

  private volatile Held held;

  /** After AnchorRotation's first anchor (default priority), before the HTTP server binds. */
  void start(@Observes @Priority(jakarta.interceptor.Interceptor.Priority.APPLICATION + 600) StartupEvent ignored) {
    registry.register(
        TLS_CONFIGURATION,
        new BaseTlsConfiguration() {
          @Override
          public KeyCertOptions getKeyStoreOptions() {
            return KeyCertOptions.wrap(keyManager);
          }

          @Override
          public SSLOptions getSSLOptions() {
            SSLOptions options = new SSLOptions();
            options.setKeyCertOptions(getKeyStoreOptions());
            return options;
          }

          @Override
          public String getName() {
            return TLS_CONFIGURATION;
          }
        });
    renewIfDue();
  }

  /** The DNS name on the leaf: the wire alias. */
  public String name() {
    return environment + "-qits-certificates";
  }

  /** The serial held now, or null. */
  public String serial() {
    Held current = held;
    return current == null ? null : current.serial();
  }

  @Scheduled(
      every = "1m",
      concurrentExecution = ConcurrentExecution.SKIP,
      identity = "own-server-certificate")
  void scheduled() {
    renewIfDue();
  }

  /** Issues a new leaf when none is held or the held one is past two thirds of its life. */
  public synchronized void renewIfDue() {
    Held current = held;
    if (current != null && clock.instant().isBefore(current.renewAt())) {
      return;
    }
    renew();
  }

  /** Issues a new leaf now, from the ACTIVE anchor. */
  public synchronized void renew() {
    try {
      KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
      generator.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
      KeyPair pair = generator.generateKeyPair();
      Leaves.Leaf leaf = leaves.issueOwn(name(), pair.getPublic());
      X509Certificate[] chain =
          CertificateFactory.getInstance("X.509")
              .generateCertificates(
                  new java.io.ByteArrayInputStream(
                      leaf.chainPem().getBytes(java.nio.charset.StandardCharsets.US_ASCII)))
              .stream()
              .map(X509Certificate.class::cast)
              .toArray(X509Certificate[]::new);
      Instant notBefore = chain[0].getNotBefore().toInstant();
      Duration life = Duration.between(notBefore, leaf.notAfter());
      held = new Held(chain, pair.getPrivate(), leaf.serial(), notBefore.plus(life.multipliedBy(2).dividedBy(3)));
      LOG.infof(
          "the 8443 listener serves its own leaf %s for %s until %s",
          leaf.serial(), name(), leaf.notAfter());
    } catch (NoActiveAnchor | AnchorStoreException none) {
      LOG.warnf("the 8443 listener has no leaf yet: %s", none.getMessage());
    } catch (Exception failure) {
      LOG.errorf("the 8443 listener's leaf could not be made: %s", failure.toString());
    }
  }

  /** Picks the one leaf for every handshake, read at the handshake. */
  final class SwappingKeyManager extends X509ExtendedKeyManager {

    private static final String ALIAS = "own";

    @Override
    public String chooseEngineServerAlias(String keyType, Principal[] issuers, SSLEngine engine) {
      return choose(keyType);
    }

    @Override
    public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
      return choose(keyType);
    }

    private String choose(String keyType) {
      Held current = held;
      return current != null && keyType != null && keyType.equals(current.key().getAlgorithm())
          ? ALIAS
          : null;
    }

    @Override
    public X509Certificate[] getCertificateChain(String alias) {
      Held current = held;
      return ALIAS.equals(alias) && current != null ? current.chain() : null;
    }

    @Override
    public PrivateKey getPrivateKey(String alias) {
      Held current = held;
      return ALIAS.equals(alias) && current != null ? current.key() : null;
    }

    @Override
    public String[] getServerAliases(String keyType, Principal[] issuers) {
      return choose(keyType) == null ? null : new String[] {ALIAS};
    }

    @Override
    public String[] getClientAliases(String keyType, Principal[] issuers) {
      return null;
    }

    @Override
    public String chooseClientAlias(String[] keyType, Principal[] issuers, Socket socket) {
      return null;
    }

    @Override
    public String chooseEngineClientAlias(String[] keyType, Principal[] issuers, SSLEngine engine) {
      return null;
    }
  }
}
