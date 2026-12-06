package eu.wohlben.qits.certificates.testdb;

import java.util.Map;
import java.util.Set;
import org.eclipse.microprofile.config.spi.ConfigSource;

/**
 * Hands the running {@link EmbeddedPg} to every {@code @QuarkusTest} in this module, for both
 * datasources the service boots: its own {@code certificates} and the eventstream jar's outbox.
 * The port is chosen at run time, so this is a config source rather than lines in the test
 * properties. Registered through {@code META-INF/services}; ordinal 500 wins over every file.
 */
public class EmbeddedPgConfigSource implements ConfigSource {

  /** This service's own store. Named for this repository, so no other suite can mean it. */
  private static final String CERTIFICATES_DATABASE = "certificates_svc";

  /** The outbox's store. */
  private static final String EVENTSTREAM_DATABASE = "eventstream_certificates";

  private final Map<String, String> values =
      Map.of(
          "quarkus.datasource.certificates.jdbc.url", EmbeddedPg.url(CERTIFICATES_DATABASE),
          "quarkus.datasource.certificates.username", EmbeddedPg.USER,
          "quarkus.datasource.certificates.password", EmbeddedPg.PASSWORD,
          "quarkus.datasource.eventstream.jdbc.url", EmbeddedPg.url(EVENTSTREAM_DATABASE),
          "quarkus.datasource.eventstream.username", EmbeddedPg.USER,
          "quarkus.datasource.eventstream.password", EmbeddedPg.PASSWORD);

  @Override
  public int getOrdinal() {
    return 500;
  }

  @Override
  public Set<String> getPropertyNames() {
    return values.keySet();
  }

  @Override
  public String getValue(String propertyName) {
    return values.get(propertyName);
  }

  @Override
  public String getName() {
    return "embedded-pg";
  }
}
