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
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

/** Every public certificate this service served, once per serial ({@code certificates_public_serial}). */
@ApplicationScoped
public class PublicSerials {

  /**
   * How a serial reached this service. No new value is added for the temporary certificate: an
   * older image reads this column with {@code valueOf}, and a rollback must not fail on it. The
   * temporary one is told apart by its issuer ({@link Recorded#temporary()}).
   */
  public enum Source {
    /** Made by this service: an ACME order, or the temporary certificate it signs itself. */
    ORDERED,
    /** Taken from the edges' volume (follower mode before qits-3257's cleanup, then adoption). */
    IMPORTED
  }

  /** One recorded serial. */
  public record Recorded(
      String serial,
      List<String> names,
      Instant notBefore,
      Instant notAfter,
      boolean staging,
      Source source,
      Instant recordedAt,
      boolean announced,
      String issuer) {

    /** Whether the platform CA signed it: the temporary certificate. */
    public boolean temporary() {
      return PublicCertificate.isTemporary(issuer);
    }
  }

  @Inject
  @DataSource("certificates")
  AgroalDataSource dataSource;

  @Inject Clock clock;

  /**
   * Records {@code certificate} unless its serial is already there.
   *
   * @return whether this call inserted it
   */
  public boolean record(PublicCertificate certificate, Source source) {
    try (Connection connection = dataSource.getConnection();
        PreparedStatement insert =
            connection.prepareStatement(
                """
                insert into certificates_public_serial
                  (serial, names, not_before, not_after, issuer, staging, source, recorded_at)
                values (?, ?, ?, ?, ?, ?, ?, ?)
                on conflict (serial) do nothing
                """)) {
      insert.setString(1, certificate.serial());
      insert.setString(2, String.join("\n", certificate.names()));
      insert.setTimestamp(3, Timestamp.from(certificate.notBefore()));
      insert.setTimestamp(4, Timestamp.from(certificate.notAfter()));
      insert.setString(5, certificate.issuer());
      insert.setBoolean(6, certificate.staging());
      insert.setString(7, source.name());
      insert.setTimestamp(8, Timestamp.from(clock.instant()));
      return insert.executeUpdate() == 1;
    } catch (SQLException failure) {
      throw new IllegalStateException("could not record a public certificate serial", failure);
    }
  }

  /**
   * The Let's Encrypt serial recorded last before {@code serial}, if any. Temporary serials are
   * skipped: CertificateIssued names the previous TRUSTED serial, so a holder of the temporary one
   * compares the new certificate with no names and takes it (qits-3257).
   */
  public Optional<Recorded> previous(String serial) {
    return one(
        """
        select serial, names, not_before, not_after, staging, source, recorded_at, announced, issuer
          from certificates_public_serial
         where serial <> ?
           and issuer not like 'CN=qits platform CA %'
           and issuer not like '%,CN=qits platform CA %'
           and recorded_at <= (select recorded_at from certificates_public_serial where serial = ?)
         order by recorded_at desc, serial desc
         limit 1
        """,
        serial,
        serial);
  }

  /** One serial, if recorded. */
  public Optional<Recorded> find(String serial) {
    return one(
        """
        select serial, names, not_before, not_after, staging, source, recorded_at, announced, issuer
          from certificates_public_serial where serial = ?
        """,
        serial);
  }

  /** Marks {@code serial} announced. */
  public void announced(String serial) {
    try (Connection connection = dataSource.getConnection();
        PreparedStatement update =
            connection.prepareStatement(
                "update certificates_public_serial set announced = true where serial = ?")) {
      update.setString(1, serial);
      update.executeUpdate();
    } catch (SQLException failure) {
      throw new IllegalStateException("could not mark a serial announced", failure);
    }
  }

  /** The serials recorded but not yet announced, oldest first. */
  public List<Recorded> unannounced() {
    try (Connection connection = dataSource.getConnection();
        PreparedStatement query =
            connection.prepareStatement(
                """
                select serial, names, not_before, not_after, staging, source, recorded_at, announced, issuer
                  from certificates_public_serial where not announced order by recorded_at, serial
                """);
        ResultSet result = query.executeQuery()) {
      List<Recorded> rows = new java.util.ArrayList<>();
      while (result.next()) {
        rows.add(row(result));
      }
      return rows;
    } catch (SQLException failure) {
      throw new IllegalStateException("could not read the serials", failure);
    }
  }

  /** Forgets every serial; for the suite. */
  public void clear() {
    try (Connection connection = dataSource.getConnection();
        PreparedStatement delete =
            connection.prepareStatement("delete from certificates_public_serial")) {
      delete.executeUpdate();
    } catch (SQLException failure) {
      throw new IllegalStateException("could not clear the serials", failure);
    }
  }

  private Optional<Recorded> one(String sql, String... parameters) {
    try (Connection connection = dataSource.getConnection();
        PreparedStatement query = connection.prepareStatement(sql)) {
      for (int i = 0; i < parameters.length; i++) {
        query.setString(i + 1, parameters[i]);
      }
      try (ResultSet result = query.executeQuery()) {
        return result.next() ? Optional.of(row(result)) : Optional.empty();
      }
    } catch (SQLException failure) {
      throw new IllegalStateException("could not read a serial", failure);
    }
  }

  private static Recorded row(ResultSet result) throws SQLException {
    String names = result.getString(2);
    return new Recorded(
        result.getString(1),
        names.isEmpty() ? List.of() : Arrays.asList(names.split("\n")),
        result.getTimestamp(3).toInstant(),
        result.getTimestamp(4).toInstant(),
        result.getBoolean(5),
        Source.valueOf(result.getString(6)),
        result.getTimestamp(7).toInstant(),
        result.getBoolean(8),
        result.getString(9));
  }
}
