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
    certificates.forget();
    orders.reset();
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
