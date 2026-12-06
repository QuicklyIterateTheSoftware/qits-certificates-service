package eu.wohlben.qits.certificates.support;

import eu.wohlben.qits.certificates.acme.PemCertificateStore;
import eu.wohlben.qits.certificates.publiccert.AcmeOrders;
import eu.wohlben.qits.certificates.publiccert.AcmeSettings;
import jakarta.enterprise.context.ApplicationScoped;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import org.shredzone.acme4j.util.KeyPairUtils;

/**
 * The suite's ACME: records every order and installs a stand-in certificate for its names. No
 * test calls Let's Encrypt or Hetzner.
 */
@ApplicationScoped
public class StubAcmeOrders implements AcmeOrders {

  /** One order the reconcile placed. */
  public record Placed(AcmeSettings.Mode mode, Set<String> names, Path store, Path account) {}

  private final List<Placed> placed = Collections.synchronizedList(new ArrayList<>());

  @Override
  public void order(AcmeSettings.Mode mode, Set<String> names, Path store, Path account)
      throws Exception {
    placed.add(new Placed(mode, Set.copyOf(names), store, account));
    Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    PublicPems.Pair pair =
        PublicPems.make(
            List.copyOf(names),
            now.minus(1, ChronoUnit.HOURS),
            now.plus(90, ChronoUnit.DAYS),
            mode == AcmeSettings.Mode.STAGING);
    new PemCertificateStore(store)
        .install(KeyPairUtils.readKeyPair(new java.io.StringReader(pair.keyPem())), pair.chainPem());
  }

  public List<Placed> placed() {
    return List.copyOf(placed);
  }

  public void reset() {
    placed.clear();
  }
}
