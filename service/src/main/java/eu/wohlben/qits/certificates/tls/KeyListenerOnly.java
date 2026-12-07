package eu.wohlben.qits.certificates.tls;

import eu.wohlben.qits.ingress.tls.WildcardListener;
import io.quarkus.vertx.http.runtime.filters.Filters;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;

/**
 * The certificate WITH its key is served only on the key listener, 8443 (qits-3257): on plain
 * HTTP, 8080 behind the private edge, its path answers 404 before authentication, so the key never
 * crosses the overlay in clear. On 443, the platform certificate's own listener (qits-3260), it
 * answers 404 too: the key has one listener, the one its one caller, the deployer, dials. The status
 * path beside it is served everywhere.
 */
@ApplicationScoped
public class KeyListenerOnly {

  /** The path of the certificate with its key. */
  public static final String KEY_PATH = "/certificates/api/public-certificate";

  @Inject WildcardListener wildcard;

  void register(@Observes Filters filters) {
    filters.register(
        context -> {
          String path = context.normalizedPath();
          if ((!context.request().isSSL() || wildcard.arrivedHere(context.request()))
              && (KEY_PATH.equals(path) || (KEY_PATH + "/").equals(path))) {
            context
                .response()
                .setStatusCode(404)
                .putHeader("Content-Type", "application/json")
                .end("{\"error\":\"not found\"}");
            return;
          }
          context.next();
        },
        // Before authentication and before the REST layer.
        Integer.MAX_VALUE - 10);
  }
}
