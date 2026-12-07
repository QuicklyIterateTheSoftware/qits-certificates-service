package eu.wohlben.qits.certificates.ingress;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.smallrye.config.ConfigSourceFactory;
import io.smallrye.config.ConfigValue;
import io.smallrye.config.EnvConfigSource;
import io.smallrye.config.PropertiesConfigSource;
import io.smallrye.config.SmallRyeConfig;
import io.smallrye.config.SmallRyeConfigBuilder;
import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.ServiceLoader;
import org.junit.jupiter.api.Test;

/**
 * This service's configuration resolved the way the NATIVE image resolves it, under the deployer's
 * variables for {@code tls: wildcard} (qits-3260).
 *
 * <p>A native image has no {@code application.properties} source at 250: Quarkus records the file at
 * build time into "Runtime Values" at ordinal 0 (qits-idp's gate went on in production that way,
 * while every JVM test showed it off). So no Quarkus application is built here: the configuration is
 * made from the parts the binary has, this module's {@code application.properties} (prod profile)
 * as "Runtime Values" at 0, the deployer's variables as the environment at 300, the defaults Quarkus
 * gives the two server keys, and the run-time config source factories found on the class path.
 */
class NativeConfigResolutionTest {

  /** What the deployer sets for this service with tls: wildcard. */
  private static final Map<String, String> DEPLOYER =
      Map.of(
          "QITS_TLS_CERT_FILE", "/run/secrets/qits-tls.crt",
          "QITS_TLS_KEY_FILE", "/run/secrets/qits-tls.key",
          "QITS_SERVED_HOSTS", "certificates.qits.wohlben.eu",
          "QITS_DOMAIN", "wohlben.eu",
          "QITS_ENVIRONMENT", "dev",
          "QITS_RESOURCE_IDP_CLIENT_ID", "dev-qits-certificates",
          "QITS_RESOURCE_IDP_CLIENT_SECRET", "secret");

  /** Quarkus' and the mapping's defaults for the keys that matter here. */
  private static final Map<String, String> DEFAULTS =
      Map.of(
          "quarkus.http.ssl-port", "8443",
          "qits.ingress.auth.enabled", "false",
          "qits.ingress.cors.enabled", "false",
          "qits.ingress.tls.separate-listener", "false");

  /** Keys the library decides; a line in application.properties would pin them in both modes. */
  private static final List<String> LIBRARY_KEYS =
      List.of(
          "qits.ingress.auth.enabled",
          "qits.ingress.cors.enabled",
          "qits.ingress.shutdown.delay",
          "qits.ingress.hosts");

  @Test
  void theKeyListenerKeepsItsPortAndCertificateInTheNativeImage() throws Exception {
    SmallRyeConfig config = nativeConfig(runtimeValues(), DEPLOYER);
    ConfigValue port = config.getConfigValue("quarkus.http.ssl-port");
    assertEquals("8443", port.getValue());
    assertTrue(port.getSourceName().contains("Runtime Values"), port.getSourceName());
    ConfigValue tls = config.getConfigValue("quarkus.http.tls-configuration-name");
    assertEquals("qits-certificates-server", tls.getValue());
    assertTrue(tls.getSourceName().contains("Runtime Values"), tls.getSourceName());
    assertEquals("true", config.getRawValue("qits.ingress.tls.separate-listener"));
  }

  @Test
  void directIngressIsOnFromTheLibraryInTheNativeImage() throws Exception {
    SmallRyeConfig config = nativeConfig(runtimeValues(), DEPLOYER);
    for (String key : List.of("qits.ingress.auth.enabled", "qits.ingress.cors.enabled")) {
      ConfigValue value = config.getConfigValue(key);
      assertEquals("true", value.getValue(), key);
      assertTrue(value.getSourceName().contains("direct ingress"), key + ": " + value.getSourceName());
    }
    assertEquals("certificates.qits.wohlben.eu", config.getRawValue("qits.ingress.hosts"));
    assertEquals("/certificates/api/anchors", config.getRawValue("qits.ingress.anonymous-paths"));
  }

  @Test
  void withoutTheCertificateNothingIsOnInTheNativeImage() throws Exception {
    Map<String, String> behindTheEdge = new HashMap<>(DEPLOYER);
    behindTheEdge.remove("QITS_TLS_CERT_FILE");
    behindTheEdge.remove("QITS_TLS_KEY_FILE");
    SmallRyeConfig config = nativeConfig(runtimeValues(), behindTheEdge);
    assertEquals("false", config.getRawValue("qits.ingress.auth.enabled"));
    assertEquals("false", config.getRawValue("qits.ingress.cors.enabled"));
    assertEquals("8443", config.getRawValue("quarkus.http.ssl-port"));
    assertEquals("qits-certificates-server", config.getRawValue("quarkus.http.tls-configuration-name"));
  }

  @Test
  void theSettingTurnsItOff() throws Exception {
    Map<String, String> environment = new HashMap<>(DEPLOYER);
    environment.put("QITS_INGRESS_TLS_ENABLED", "false");
    SmallRyeConfig config = nativeConfig(runtimeValues(), environment);
    assertEquals("false", config.getRawValue("qits.ingress.auth.enabled"));
  }

  @Test
  void applicationPropertiesSetsNoKeyTheLibraryDecides() throws Exception {
    Map<String, String> values = runtimeValues();
    for (String key : LIBRARY_KEYS) {
      assertTrue(!values.containsKey(key), key + " is set in application.properties");
    }
  }

  private static SmallRyeConfig nativeConfig(
      Map<String, String> runtimeValues, Map<String, String> environment) {
    SmallRyeConfigBuilder builder =
        new SmallRyeConfigBuilder()
            .addDefaultInterceptors()
            .withDefaultValues(DEFAULTS)
            .withSources(new PropertiesConfigSource(runtimeValues, "Runtime Values", 0))
            .withSources(new EnvConfigSource(environment, 300));
    for (ConfigSourceFactory factory : ServiceLoader.load(ConfigSourceFactory.class)) {
      if (factory.getClass().getName().startsWith("eu.wohlben.qits.")) {
        builder.withSources(factory);
      }
    }
    return builder.build();
  }

  /** This module's application.properties as the prod build records it. */
  private static Map<String, String> runtimeValues() throws Exception {
    Properties file = new Properties();
    try (Reader reader =
        Files.newBufferedReader(Path.of("src/main/resources/application.properties"))) {
      file.load(reader);
    }
    Map<String, String> values = new HashMap<>();
    for (String key : file.stringPropertyNames()) {
      if (!key.startsWith("%")) {
        values.putIfAbsent(key, file.getProperty(key));
      }
    }
    for (String key : file.stringPropertyNames()) {
      if (key.startsWith("%prod.")) {
        values.put(key.substring("%prod.".length()), file.getProperty(key));
      }
    }
    return values;
  }
}
