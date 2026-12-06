package eu.wohlben.qits.certificates.publiccert;

import eu.wohlben.qits.id.Ids;
import io.agroal.api.AgroalDataSource;
import io.quarkus.agroal.DataSource;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;

/**
 * One ACME order at a time across this application's tasks: the row {@code certificate} in {@code
 * certificates_acme_lease} (the database half of qits-edge's {@code AcmeLease}). A lease left
 * behind by a dead task expires by itself. The caller reads its renewal decision again once it
 * holds the lease.
 */
@ApplicationScoped
public class AcmeLease {

  private final String owner = Ids.newId().toString();

  @Inject
  @DataSource("certificates")
  AgroalDataSource dataSource;

  @Inject Clock clock;

  /** @return false when another task holds the lease */
  public boolean acquire(Duration duration) throws Exception {
    String sql =
        """
        insert into certificates_acme_lease (lease_name, owner_id, expires_at)
        values ('certificate', ?, ?)
        on conflict (lease_name) do update
          set owner_id = excluded.owner_id, expires_at = excluded.expires_at
          where certificates_acme_lease.expires_at < ?
             or certificates_acme_lease.owner_id = excluded.owner_id
        """;
    try (var connection = dataSource.getConnection();
        var statement = connection.prepareStatement(sql)) {
      statement.setString(1, owner);
      statement.setTimestamp(2, Timestamp.from(clock.instant().plus(duration)));
      statement.setTimestamp(3, Timestamp.from(clock.instant()));
      return statement.executeUpdate() == 1;
    }
  }

  /** Releases the lease; never throws. */
  public void release() {
    try (var connection = dataSource.getConnection();
        var statement =
            connection.prepareStatement(
                "delete from certificates_acme_lease where lease_name = 'certificate' and owner_id = ?")) {
      statement.setString(1, owner);
      statement.executeUpdate();
    } catch (Exception ignored) {
      // The lease expires by itself; a release must never turn a good order into a failure.
    }
  }
}
