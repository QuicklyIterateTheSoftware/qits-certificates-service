package eu.wohlben.qits.certificates.publiccert;

import io.agroal.api.AgroalDataSource;
import io.quarkus.agroal.DataSource;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Who holds which public certificate serial ({@code certificates_holder}): one row per holder and
 * serial. A row stays until the holder acknowledges a newer serial (a 304 for it) or the serial
 * expires, so {@link ExpiringHolders} warns every holder that may still serve an old one.
 */
@ApplicationScoped
public class Holders {

  /** One holder and one serial it holds. */
  public record Holder(String holder, String serial, Instant seenAt) {}

  @Inject
  @DataSource("certificates")
  AgroalDataSource dataSource;

  @Inject Clock clock;

  /**
   * {@code holder} acknowledged {@code serial}: it asked with {@code If-None-Match} for it and got
   * 304, so it holds that one alone. Its rows of other serials go.
   */
  public void record(String holder, String serial) {
    try (Connection connection = dataSource.getConnection()) {
      upsert(connection, holder, serial);
      try (PreparedStatement delete =
          connection.prepareStatement(
              "delete from certificates_holder where holder = ? and serial <> ?")) {
        delete.setString(1, holder);
        delete.setString(2, serial);
        delete.executeUpdate();
      }
    } catch (SQLException failure) {
      throw new IllegalStateException("could not record a certificate holder", failure);
    }
  }

  /**
   * {@code holder} was served {@code serial}, or still holds it. Its other rows stay: a consumer
   * may ignore a new certificate, and the deployer fetches for many services at once.
   */
  public void served(String holder, String serial) {
    try (Connection connection = dataSource.getConnection()) {
      upsert(connection, holder, serial);
    } catch (SQLException failure) {
      throw new IllegalStateException("could not record a certificate holder", failure);
    }
  }

  private void upsert(Connection connection, String holder, String serial) throws SQLException {
    try (PreparedStatement upsert =
        connection.prepareStatement(
            """
            insert into certificates_holder (holder, serial, seen_at) values (?, ?, ?)
            on conflict (holder, serial) do update set seen_at = excluded.seen_at
            """)) {
      upsert.setString(1, holder);
      upsert.setString(2, serial);
      upsert.setTimestamp(3, Timestamp.from(clock.instant()));
      upsert.executeUpdate();
    }
  }

  /** Every holder and serial, by holder. */
  public List<Holder> all() {
    try (Connection connection = dataSource.getConnection();
        PreparedStatement query =
            connection.prepareStatement(
                "select holder, serial, seen_at from certificates_holder order by holder, serial");
        ResultSet result = query.executeQuery()) {
      List<Holder> holders = new ArrayList<>();
      while (result.next()) {
        holders.add(
            new Holder(result.getString(1), result.getString(2), result.getTimestamp(3).toInstant()));
      }
      return holders;
    } catch (SQLException failure) {
      throw new IllegalStateException("could not read the certificate holders", failure);
    }
  }

  /** Forgets every holder; for the suite. */
  public void clear() {
    try (Connection connection = dataSource.getConnection();
        PreparedStatement delete = connection.prepareStatement("delete from certificates_holder")) {
      delete.executeUpdate();
    } catch (SQLException failure) {
      throw new IllegalStateException("could not clear the certificate holders", failure);
    }
  }
}
