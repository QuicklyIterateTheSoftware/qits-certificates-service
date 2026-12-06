package eu.wohlben.qits.certificates.publiccert;

import java.nio.file.Path;
import java.util.Set;

/**
 * One ACME order: the seam between the reconcile and Let's Encrypt. The deployed bean is {@link
 * LetsEncryptOrders}; the suite replaces it, so no test ever calls an ACME directory.
 */
public interface AcmeOrders {

  /**
   * Orders a certificate for {@code names} from {@code mode}'s directory and installs it into
   * {@code store}.
   *
   * @param account the directory holding {@code account.key}, created when absent
   */
  void order(AcmeSettings.Mode mode, Set<String> names, Path store, Path account) throws Exception;
}
