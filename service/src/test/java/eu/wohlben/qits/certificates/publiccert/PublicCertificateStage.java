package eu.wohlben.qits.certificates.publiccert;

import eu.wohlben.qits.certificates.support.StubAcmeOrders;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.stream.Stream;

/** Puts the public certificate's store, the edges' old volume, database and memory back to empty. */
@ApplicationScoped
public class PublicCertificateStage {

  @Inject AcmeSettings settings;

  @Inject CertificateProjects projects;

  @Inject PublicSerials serials;

  @Inject PublicCertificates certificates;

  @Inject StubAcmeOrders orders;

  @Inject Holders holders;

  public Path importDir() {
    return settings.importDir().orElseThrow();
  }

  public Path publicDir() {
    return settings.publicDir();
  }

  public void empty() {
    delete(settings.publicDir());
    delete(importDir());
    projects.clear();
    serials.clear();
    holders.clear();
    certificates.forget();
    orders.reset();
  }

  /**
   * Serves {@code pair} as if this service had just ordered it: written into the served store as
   * it is (an invalid pair too), then read again.
   */
  public PublicCertificate serve(eu.wohlben.qits.certificates.support.PublicPems.Pair pair) {
    install(pair.chainPem(), pair.keyPem());
    certificates.reload(PublicSerials.Source.IMPORTED);
    return certificates.current().orElseThrow();
  }

  /** As an order installs it; a pair the store refuses is written as it is, to be refused on read. */
  private void install(String chain, String key) {
    try {
      new eu.wohlben.qits.certificates.acme.PemCertificateStore(certificates.servedStore())
          .install(
              org.shredzone.acme4j.util.KeyPairUtils.readKeyPair(new java.io.StringReader(key)),
              chain);
    } catch (Exception refused) {
      eu.wohlben.qits.certificates.support.PublicPems.writeCurrent(
          certificates.servedStore(),
          new eu.wohlben.qits.certificates.support.PublicPems.Pair(chain, key, null, null));
    }
  }

  /**
   * Serves the committed fixture ({@code fixtures/public-certificate/}): the same bytes, and so the
   * same serial, on every run. For the golden masters.
   */
  public PublicCertificate serveFixture() {
    try {
      String[] read = new String[2];
      int i = 0;
      for (String file : new String[] {"chain.pem", "key.pem"}) {
        try (var in =
            PublicCertificateStage.class.getResourceAsStream("/fixtures/public-certificate/" + file)) {
          read[i++] = new String(in.readAllBytes(), java.nio.charset.StandardCharsets.US_ASCII);
        }
      }
      install(read[0], read[1]);
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
    certificates.reload(PublicSerials.Source.IMPORTED);
    return certificates.current().orElseThrow();
  }

  static void delete(Path dir) {
    if (!Files.exists(dir, java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
      return;
    }
    try (Stream<Path> all = Files.walk(dir)) {
      for (Path path : all.sorted(Comparator.reverseOrder()).toList()) {
        Files.delete(path);
      }
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }
}
