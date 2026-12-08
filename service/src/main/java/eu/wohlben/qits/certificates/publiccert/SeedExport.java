package eu.wohlben.qits.certificates.publiccert;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import org.jboss.logging.Logger;

/**
 * Writes the served public certificate to {@link AcmeSettings#exportDir()} (qits-3273). Only a
 * cold boot sets it: the bootstrap's seed registry terminates TLS for {@code registry.qits.<domain>}
 * before any deployer exists to hand it a certificate, and reads the pair from this directory.
 *
 * <p>It follows what A1 serves: the temporary platform-CA certificate first, the Let's Encrypt one
 * once it is held. Layout: {@code <dir>/versions/<serial>/{tls.crt,tls.key}} and a {@code current}
 * link switched in one rename, so a reader never sees a chain with another certificate's key. Only
 * the current and the previous version are kept.
 *
 * <p>A failed write is logged and never thrown: it must not stop the service from serving.
 */
@ApplicationScoped
public class SeedExport {

  private static final Logger LOG = Logger.getLogger(SeedExport.class);

  static final String CERTIFICATE_FILE = "tls.crt";
  static final String KEY_FILE = "tls.key";

  @Inject AcmeSettings settings;

  private String exported;

  /** Writes {@code served} unless no directory is set, nothing is served, or it is written already. */
  public synchronized void export(Optional<PublicCertificate> served) {
    Optional<Path> dir = settings.exportDir();
    if (dir.isEmpty() || served.isEmpty() || served.get().serial().equals(exported)) {
      return;
    }
    PublicCertificate certificate = served.get();
    try {
      write(dir.get(), certificate);
      exported = certificate.serial();
      LOG.infof(
          "exported the %s public certificate %s to %s",
          certificate.temporary() ? "TEMPORARY" : "Let's Encrypt",
          certificate.serial(),
          dir.get());
    } catch (IOException | UncheckedIOException failure) {
      LOG.errorf(
          "exporting the public certificate %s to %s failed (%s); the next change tries again",
          certificate.serial(), dir.get(), failure.getMessage());
    }
  }

  /** Forgets what was written; for the suite. */
  public synchronized void forget() {
    exported = null;
  }

  static void write(Path root, PublicCertificate certificate) throws IOException {
    Path versions = root.resolve("versions");
    Files.createDirectories(versions);
    Path version = versions.resolve(certificate.serial());
    if (!Files.isDirectory(version)) {
      Path staging = versions.resolve(".new-" + certificate.serial());
      deleteTree(staging);
      Files.createDirectory(staging);
      Path key = staging.resolve(KEY_FILE);
      Path chain = staging.resolve(CERTIFICATE_FILE);
      Files.writeString(key, certificate.keyPem(), StandardCharsets.US_ASCII);
      Files.writeString(chain, certificate.chainPem(), StandardCharsets.US_ASCII);
      permissions(key, "rw-r-----");
      permissions(chain, "rw-r--r--");
      move(staging, version);
    }
    Path link = root.resolve(".current-" + certificate.serial());
    Files.deleteIfExists(link);
    Files.createSymbolicLink(link, root.relativize(version));
    move(link, root.resolve("current"));
    prune(versions, certificate.serial());
  }

  /** Drops every version but {@code keep} and the newest other one. */
  private static void prune(Path versions, String keep) throws IOException {
    List<Path> others;
    try (Stream<Path> listed = Files.list(versions)) {
      others =
          listed
              .filter(p -> !p.getFileName().toString().equals(keep))
              .filter(p -> !p.getFileName().toString().startsWith("."))
              .sorted(Comparator.comparing(SeedExport::modified).reversed())
              .toList();
    }
    for (Path old : others.subList(Math.min(1, others.size()), others.size())) {
      deleteTree(old);
    }
  }

  private static java.nio.file.attribute.FileTime modified(Path path) {
    try {
      return Files.getLastModifiedTime(path, LinkOption.NOFOLLOW_LINKS);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private static void deleteTree(Path dir) throws IOException {
    if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) {
      return;
    }
    try (Stream<Path> all = Files.walk(dir)) {
      for (Path path : all.sorted(Comparator.reverseOrder()).toList()) {
        Files.delete(path);
      }
    }
  }

  private static void permissions(Path path, String permissions) throws IOException {
    try {
      Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(permissions));
    } catch (UnsupportedOperationException ignored) {
      // The volume is POSIX; a test may use another file system.
    }
  }

  private static void move(Path source, Path target) throws IOException {
    try {
      Files.move(
          source, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    } catch (AtomicMoveNotSupportedException ignored) {
      Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
    }
  }
}
