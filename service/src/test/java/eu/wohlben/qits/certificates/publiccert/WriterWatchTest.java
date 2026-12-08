package eu.wohlben.qits.certificates.publiccert;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.wohlben.qits.certificates.support.PublicPems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Writer mode (cutover C2): nothing is imported from the edges' volume, but a change on it is the
 * sign that an edge still orders, and is reported.
 */
class WriterWatchTest {

  @TempDir Path dir;

  static PublicPems.Pair pair() {
    Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    return PublicPems.make(
        List.of("wohlben.eu", "*.wohlben.eu"), now.minus(1, ChronoUnit.DAYS), now.plus(60, ChronoUnit.DAYS), false);
  }

  EdgeImport writer(boolean writer) {
    EdgeImport importer = new EdgeImport();
    importer.settings = new Settings(writer, dir.resolve("edges"), dir.resolve("public"));
    importer.certificates = served(null);
    return importer;
  }

  /** A stand-in that serves {@code serial} (null: nothing). */
  static PublicCertificates served(PublicPems.Pair pair) {
    return new PublicCertificates() {
      @Override
      public Optional<PublicCertificate> trusted() {
        try {
          return pair == null
              ? Optional.empty()
              : Optional.of(PublicCertificate.of(pair.chainPem(), pair.keyPem()));
        } catch (Exception e) {
          throw new IllegalStateException(e);
        }
      }
    };
  }

  @Test
  void aWriterImportsNothingAndReportsAChangeOnTheEdgesVolume() throws Exception {
    EdgeImport importer = writer(true);
    PublicPems.writeCurrent(dir.resolve("edges"), pair());

    assertFalse(importer.importOnce(), "a writer never imports");
    assertFalse(Files.exists(dir.resolve("public")), "nothing was written");
    assertFalse(importer.watchOnce(), "the first look remembers the serial");
    assertFalse(importer.watchOnce(), "unchanged");

    PublicPems.writeCurrent(dir.resolve("edges"), pair());
    assertTrue(importer.watchOnce(), "an edge ordered again: two writers");
  }

  @Test
  void theVolumeTakingTheServedCertificateIsExpected() throws Exception {
    EdgeImport importer = writer(true);
    PublicPems.writeCurrent(dir.resolve("edges"), pair());
    assertFalse(importer.watchOnce());

    PublicPems.Pair own = pair();
    importer.certificates = served(own);
    PublicPems.writeCurrent(dir.resolve("edges"), own);
    assertFalse(importer.watchOnce(), "the edge copied this writer's certificate");
    assertFalse(Files.exists(dir.resolve("public")), "nothing was imported");

    PublicPems.writeCurrent(dir.resolve("edges"), pair());
    assertTrue(importer.watchOnce(), "another certificate: a second writer");
  }

  @Test
  void aFollowerDoesNotWatch() throws Exception {
    EdgeImport importer = writer(false);
    PublicPems.writeCurrent(dir.resolve("edges"), pair());
    assertFalse(importer.watchOnce());
  }

  /** The settings the import reads; the rest is never asked. */
  record Settings(boolean writer, Path import_, Path public_) implements AcmeSettings {

    @Override
    public Mode mode() {
      return Mode.PRODUCTION;
    }

    @Override
    public boolean stagingProof() {
      return false;
    }

    @Override
    public boolean reconcileAtStart() {
      return false;
    }

    @Override
    public Optional<String> email() {
      return Optional.empty();
    }

    @Override
    public String hetznerApiUrl() {
      return "http://dev-qits-egress:8081/hetzner/v1/";
    }

    @Override
    public Optional<Path> hetznerTokenFile() {
      return Optional.empty();
    }

    @Override
    public Optional<List<String>> additionalNames() {
      return Optional.empty();
    }

    @Override
    public List<String> environments() {
      return List.of("dev");
    }

    @Override
    public Duration reconcileDebounce() {
      return Duration.ofSeconds(30);
    }

    @Override
    public Path publicDir() {
      return public_;
    }

    @Override
    public Optional<Path> importDir() {
      return Optional.of(import_);
    }

    @Override
    public Optional<Path> exportDir() {
      return Optional.empty();
    }

    @Override
    public Duration renewBefore() {
      return Duration.ofDays(30);
    }

    @Override
    public Duration dnsTimeout() {
      return Duration.ofMinutes(10);
    }
  }
}
