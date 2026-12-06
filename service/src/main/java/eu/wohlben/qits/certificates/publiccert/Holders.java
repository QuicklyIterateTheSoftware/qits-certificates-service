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

/** Who holds which public certificate serial ({@code certificates_holder}). */
@ApplicationScoped
public class Holders {

  /** One holder and the serial it fetched last. */
  public record Holder(String holder, String serial, Instant seenAt) {}

  @Inject
  @DataSource("certificates")
  AgroalDataSource dataSource;

  @Inject Clock clock;

  /** Records that {@code holder} holds {@code serial} now. */
  public void record(String holder, String serial) {
    try (Connection connection = dataSource.getConnection();
        PreparedStatement upsert =
            connection.prepareStatement(
                """
                insert into certificates_holder (holder, serial, seen_at) values (?, ?, ?)
                on conflict (holder) do update set serial = excluded.serial, seen_at = excluded.seen_at
                """)) {
      upsert.setString(1, holder);
      upsert.setString(2, serial);
      upsert.setTimestamp(3, Timestamp.from(clock.instant()));
      upsert.executeUpdate();
    } catch (SQLException failure) {
      throw new IllegalStateException("could not record a certificate holder", failure);
    }
  }

  /** Every holder, by name. */
  public List<Holder> all() {
    try (Connection connection = dataSource.getConnection();
        PreparedStatement query =
            connection.prepareStatement(
                "select holder, serial, seen_at from certificates_holder order by holder");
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
