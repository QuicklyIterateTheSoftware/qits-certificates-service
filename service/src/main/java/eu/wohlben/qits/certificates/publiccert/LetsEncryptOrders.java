package eu.wohlben.qits.certificates.publiccert;

import eu.wohlben.qits.certificates.acme.AcmeCertificateIssuer;
import eu.wohlben.qits.certificates.acme.AuthoritativeDnsPropagation;
import eu.wohlben.qits.certificates.acme.CertificateRequest;
import eu.wohlben.qits.certificates.acme.HetznerBearer;
import eu.wohlben.qits.certificates.acme.HetznerDnsChallengeProvider;
import eu.wohlben.qits.certificates.acme.HetznerRoute;
import eu.wohlben.qits.certificates.acme.PemCertificateStore;
import io.quarkus.arc.DefaultBean;
import io.quarkus.oidc.client.OidcClients;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.Set;
import org.eclipse.microprofile.config.inject.ConfigProperty;

/**
 * Orders from Let's Encrypt. DNS-01 records are written through Hetzner's RRSet API at {@link
 * AcmeSettings#hetznerApiUrl()} (the qits-egress {@code hetzner} route, with this service's own
 * {@code qits} bearer), and each TXT rrset it creates carries {@link #OWNER_LABEL}. The ACME
 * directory itself is called directly.
 *
 * <p><b>Production is refused unless this service is the writer.</b> The reconcile never asks for
 * it in follower mode; this check makes sure of it.
 */
@ApplicationScoped
@DefaultBean
public class LetsEncryptOrders implements AcmeOrders {

  static final URI STAGING = URI.create("https://acme-staging-v02.api.letsencrypt.org/directory");
  static final URI PRODUCTION = URI.create("https://acme-v02.api.letsencrypt.org/directory");

  /** The Hetzner label on every TXT rrset this service creates (qits-3257, contract G1). */
  public static final Map<String, String> OWNER_LABEL = Map.of("qits-owner", "qits-certificates");

  @Inject AcmeSettings settings;

  @Inject OidcClients clients;

  @ConfigProperty(name = "qits.certificates.domain")
  java.util.Optional<String> domain;

  @Override
  public void order(AcmeSettings.Mode mode, Set<String> names, Path store, Path account)
      throws Exception {
    URI directory = directory(mode, settings.writer());
    String zone = domain.map(String::strip).filter(d -> !d.isEmpty()).orElseThrow(
        () -> new IllegalStateException("no domain: set QITS_DOMAIN"));
    HetznerRoute route =
        HetznerRoute.fixed(
            HetznerRoute.plainClient(), URI.create(settings.hetznerApiUrl()), bearer());
    new AcmeCertificateIssuer(
            new HetznerDnsChallengeProvider(route, zone, OWNER_LABEL),
            new AuthoritativeDnsPropagation(),
            new PemCertificateStore(store))
        .issue(
            new CertificateRequest(
                directory,
                settings.email().map(String::strip).orElse("hostmaster@" + zone),
                names,
                account,
                settings.dnsTimeout()));
  }

  /** The directory of {@code mode}; production only for a writer. */
  static URI directory(AcmeSettings.Mode mode, boolean writer) {
    return switch (mode) {
      case STAGING -> STAGING;
      case PRODUCTION -> {
        if (!writer) {
          throw new IllegalStateException(
              "a production order needs qits.certificates.acme.writer=true");
        }
        yield PRODUCTION;
      }
      case OFF -> throw new IllegalStateException("ACME mode is off");
    };
  }

  /** The token file's content when one is set, else this service's own {@code qits} token. */
  private HetznerBearer bearer() {
    if (settings.hetznerTokenFile().isPresent()) {
      Path file = settings.hetznerTokenFile().get();
      return () -> {
        String token = Files.readString(file, StandardCharsets.UTF_8).strip();
        if (token.isEmpty()) {
          throw new IllegalStateException("the Hetzner token file " + file + " is empty");
        }
        return token;
      };
    }
    return () ->
        clients
            .getClient("qits")
            .getTokens()
            .await()
            .atMost(Duration.ofSeconds(30))
            .getAccessToken();
  }
}
