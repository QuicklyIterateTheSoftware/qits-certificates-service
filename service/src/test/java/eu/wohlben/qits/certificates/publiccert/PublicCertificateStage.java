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

/** Puts the public certificate's volume, edge volume, database and memory back to empty. */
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

  /** Serves {@code pair} as if the edges' certificate had just been imported. */
  public PublicCertificate serve(eu.wohlben.qits.certificates.support.PublicPems.Pair pair) {
    eu.wohlben.qits.certificates.support.PublicPems.writeCurrent(importDir(), pair);
    try {
      importer().importOnce();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
    return certificates.current().orElseThrow();
  }

  @Inject EdgeImport importer;

  /**
   * Serves the committed fixture ({@code fixtures/public-certificate/}): the same bytes, and so the
   * same serial, on every run. For the golden masters.
   */
  public PublicCertificate serveFixture() {
    try {
      Path current = importDir().resolve("current");
      java.nio.file.Files.createDirectories(current);
      for (String[] file : new String[][] {{"chain.pem", "lets-encrypt.crt"}, {"key.pem", "lets-encrypt.key"}}) {
        try (var in =
            PublicCertificateStage.class.getResourceAsStream("/fixtures/public-certificate/" + file[0])) {
          java.nio.file.Files.write(current.resolve(file[1]), in.readAllBytes());
        }
      }
      importer.importOnce();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
    return certificates.current().orElseThrow();
  }

  private EdgeImport importer() {
    return importer;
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
