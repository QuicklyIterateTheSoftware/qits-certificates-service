package eu.wohlben.qits.certificates.publiccert;

import io.agroal.api.AgroalDataSource;
import io.quarkus.agroal.DataSource;
import io.quarkus.runtime.StartupEvent;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * The projects the public certificate is ordered for: slug to whether the project supports
 * environments, from qits-projects' lifecycle events (ported from qits-edge's {@code
 * EdgeProjects}).
 *
 * <p>The project {@value #PLATFORM} is always in {@link #projects()}, even before any event: the
 * platform's own services are served on {@code *.qits.<domain>}, and a cold boot's first
 * certificate cannot wait for events.
 */
@ApplicationScoped
public class CertificateProjects {

  /** The platform's own project, always on the certificate. */
  public static final String PLATFORM = "qits";

  private static final Pattern LABEL = Pattern.compile("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?");

  @Inject
  @DataSource("certificates")
  AgroalDataSource dataSource;

  private volatile Map<String, Boolean> present = Map.of();

  void load(@Observes StartupEvent ignored) {
    try (Connection connection = dataSource.getConnection()) {
      present = readAll(connection);
    } catch (SQLException failure) {
      throw new IllegalStateException("could not load the project projection", failure);
    }
  }

  static boolean isLabel(String slug) {
    return slug != null && LABEL.matcher(slug).matches();
  }

  /**
   * The projects present, OLDEST FIRST (by the earliest event that named them), plus {@value
   * #PLATFORM} (without environments) when no event named it. The order is the keep order of the
   * 100-name cap.
   */
  public Map<String, Boolean> projects() {
    Map<String, Boolean> projects = present;
    if (projects.containsKey(PLATFORM)) {
      return projects;
    }
    LinkedHashMap<String, Boolean> withPlatform = new LinkedHashMap<>(projects);
    withPlatform.put(PLATFORM, Boolean.FALSE);
    return Collections.unmodifiableMap(withPlatform);
  }

  /**
   * Records one lifecycle frame, if it is newer than what the slug holds.
   *
   * <p>A slug's first-seen time is the earliest frame that named it, also across a delete and a
   * later create, so replays in any order give the same keep order.
   *
   * <p>REQUIRES_NEW: the eventstream claim ledger lives in another datasource, and this row commits
   * on its own; a replay of the same frame changes nothing.
   *
   * @return whether the set of present slugs changed
   */
  @Transactional(Transactional.TxType.REQUIRES_NEW)
  public boolean apply(
      String slug,
      String projectId,
      boolean isPresent,
      boolean supportsEnvironments,
      String eventId,
      Instant occurredAt) {
    if (eventId == null || eventId.isBlank() || occurredAt == null) {
      throw new IllegalArgumentException("A project lifecycle frame needs an id and occurredAt.");
    }
    if (!isLabel(slug)) {
      throw new IllegalArgumentException("`" + slug + "` is not a DNS label.");
    }
    try (Connection connection = dataSource.getConnection()) {
      Boolean recorded = recordedPresence(connection, slug, eventId, occurredAt);
      if (recorded == null) {
        return false;
      }
      try (PreparedStatement upsert =
          connection.prepareStatement(
              """
              insert into certificates_project
                (slug, project_id, present, supports_environments, event_id, occurred_at,
                 first_seen_at)
              values (?, ?, ?, ?, ?, ?, ?)
              on conflict (slug) do update
                set first_seen_at = least(certificates_project.first_seen_at, excluded.first_seen_at),
                    project_id = excluded.project_id,
                    present = excluded.present,
                    supports_environments = excluded.supports_environments,
                    event_id = excluded.event_id,
                    occurred_at = excluded.occurred_at
              """)) {
        upsert.setString(1, slug);
        upsert.setString(2, projectId == null ? "" : projectId);
        upsert.setBoolean(3, isPresent);
        upsert.setBoolean(4, supportsEnvironments);
        upsert.setString(5, eventId);
        upsert.setTimestamp(6, Timestamp.from(occurredAt));
        upsert.setTimestamp(7, Timestamp.from(occurredAt));
        upsert.executeUpdate();
      }
      present = readAll(connection);
      return recorded != isPresent;
    } catch (SQLException failure) {
      throw new IllegalStateException("could not record the project projection", failure);
    }
  }

  /** Forgets every project; for the suite. */
  @Transactional(Transactional.TxType.REQUIRES_NEW)
  public void clear() {
    try (Connection connection = dataSource.getConnection();
        PreparedStatement delete = connection.prepareStatement("delete from certificates_project")) {
      delete.executeUpdate();
      present = Map.of();
    } catch (SQLException failure) {
      throw new IllegalStateException("could not clear the project projection", failure);
    }
  }

  /** The slug's recorded presence when the frame is newer, FALSE when unknown, null when older. */
  private static Boolean recordedPresence(
      Connection connection, String slug, String eventId, Instant occurredAt) throws SQLException {
    try (PreparedStatement read =
        connection.prepareStatement(
            "select occurred_at, event_id, present from certificates_project where slug = ? for update")) {
      read.setString(1, slug);
      try (ResultSet result = read.executeQuery()) {
        if (!result.next()) {
          return Boolean.FALSE;
        }
        Instant recordedAt = result.getTimestamp(1).toInstant();
        int order = occurredAt.compareTo(recordedAt);
        boolean newer = order > 0 || (order == 0 && eventId.compareTo(result.getString(2)) > 0);
        return newer ? result.getBoolean(3) : null;
      }
    }
  }

  private static Map<String, Boolean> readAll(Connection connection) throws SQLException {
    LinkedHashMap<String, Boolean> present = new LinkedHashMap<>();
    try (PreparedStatement query =
            connection.prepareStatement(
                "select slug, supports_environments from certificates_project where present"
                    + " order by first_seen_at, slug");
        ResultSet result = query.executeQuery()) {
      while (result.next()) {
        present.put(result.getString(1), result.getBoolean(2));
      }
    }
    return Collections.unmodifiableMap(present);
  }
}
