package eu.wohlben.qits.certificates.control;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The qits-3257 incident of 2026-12-07: the scheduled daily tick fired on an executor thread before
 * the startup run had read the volume, saw nothing held, and made a second ACTIVE anchor beside the
 * one on the volume. Nothing may advance the state machine or make an anchor from memory that was
 * never read from the volume.
 */
class AnchorsStartupTest {

  static final Instant T0 = Instant.parse("2026-11-25T10:00:00Z");

  @TempDir Path ca;

  Anchors on(Path dir) {
    return new Anchors(dir, AnchorPolicy.defaults("dev"), new MutableClock(T0));
  }

  List<String> entries() throws Exception {
    try (Stream<Path> all = Files.list(ca.resolve("anchors"))) {
      return all.map(p -> p.getFileName().toString()).sorted().toList();
    }
  }

  /** A volume that already holds one ACTIVE anchor, as on every boot but the first. */
  String oneActive() throws Exception {
    Anchors first = on(ca);
    first.start();
    List<String> held = entries();
    assertEquals(1, held.size());
    return held.get(0);
  }

  @Test
  void aTickBeforeTheStartupLoadReadsTheVolumeAndMakesNothing() throws Exception {
    String existing = oneActive();
    Anchors restarted = on(ca);
    assertFalse(restarted.loaded());
    assertFalse(restarted.readiness().up());
    assertEquals("the anchors are not loaded yet", restarted.readiness().reason());
    assertTrue(restarted.signer().isEmpty(), "not ready: no signer, nothing made");

    restarted.tick();

    assertEquals(List.of(existing), entries());
    assertTrue(restarted.readiness().up(), restarted.readiness().reason());
  }

  @Test
  void theScheduledTickRacingTheStartupRunNeverMakesAnAnchor() throws Exception {
    String existing = oneActive();
    ExecutorService pool = Executors.newFixedThreadPool(3);
    try {
      for (int i = 0; i < 300; i++) {
        Anchors restarted = on(ca);
        CountDownLatch go = new CountDownLatch(1);
        Future<?> scheduled =
            pool.submit(
                () -> {
                  go.await();
                  restarted.tick();
                  return null;
                });
        Future<?> signer =
            pool.submit(
                () -> {
                  go.await();
                  restarted.signer();
                  restarted.readiness();
                  return null;
                });
        Future<?> startup =
            pool.submit(
                () -> {
                  go.await();
                  restarted.start();
                  return null;
                });
        go.countDown();
        scheduled.get(10, TimeUnit.SECONDS);
        signer.get(10, TimeUnit.SECONDS);
        startup.get(10, TimeUnit.SECONDS);
        assertEquals(List.of(existing), entries(), "iteration " + i);
        assertTrue(restarted.readiness().up(), "iteration " + i);
      }
    } finally {
      pool.shutdownNow();
    }
  }

  @Test
  void anUnreadableAnchorIsNotAnEmptyVolume() throws Exception {
    String existing = oneActive();
    Path dir = ca.resolve("anchors").resolve(existing);
    Files.writeString(dir.resolve("state.json"), "{half written");

    Anchors restarted = on(ca);
    assertThrows(AnchorStoreException.class, restarted::tick);
    assertEquals(List.of(existing), entries(), "no new anchor beside the unreadable one");
    assertFalse(restarted.readiness().up());
  }

  @Test
  void aSecondActiveAnchorIsAnErrorNamingBoth() throws Exception {
    String first = oneActive();
    Path other = Files.createTempDirectory(ca, "other");
    Anchors elsewhere = on(other);
    elsewhere.start();
    Anchor stray = elsewhere.all().get(0);
    Path target = ca.resolve("anchors").resolve(stray.directory().getFileName());
    Files.createDirectories(target);
    try (Stream<Path> files = Files.list(stray.directory())) {
      for (Path file : files.toList()) {
        Files.copy(file, target.resolve(file.getFileName()));
      }
    }

    List<String> errors = new CopyOnWriteArrayList<>();
    Handler capture =
        new Handler() {
          @Override
          public void publish(LogRecord record) {
            if (record.getLevel().intValue() >= Level.SEVERE.intValue()) {
              String message = record.getMessage();
              Object[] parameters = record.getParameters();
              errors.add(
                  parameters == null ? message : String.format(message, parameters));
            }
          }

          @Override
          public void flush() {}

          @Override
          public void close() {}
        };
    Logger logger = Logger.getLogger(Anchors.class.getName());
    logger.addHandler(capture);
    Anchors restarted = on(ca);
    try {
      restarted.start();
    } finally {
      logger.removeHandler(capture);
    }

    assertEquals(2, entries().size(), "nothing is made or removed");
    assertFalse(restarted.readiness().up());
    assertEquals("2 ACTIVE anchors are loaded, not 1", restarted.readiness().reason());
    assertTrue(
        errors.stream()
            .anyMatch(
                e ->
                    e.contains("2 ACTIVE anchors")
                        && e.contains(first)
                        && e.contains(stray.id())),
        errors.toString());
  }
}
