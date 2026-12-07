package eu.wohlben.qits.certificates.support;

import java.io.IOException;
import java.io.StringWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.shredzone.acme4j.util.KeyPairUtils;

/**
 * Stand-ins for Let's Encrypt certificates, made by the suite: a fake issuer and a leaf for the
 * given names, written as the store and the edges write them ({@code lets-encrypt.crt} is the leaf
 * then the issuer, {@code lets-encrypt.key} the key pair).
 */
public final class PublicPems {

  /** The issuer name of a production stand-in. */
  public static final String PRODUCTION_ISSUER = "CN=Suite Encrypt R1,O=Suite";

  /** The issuer name of a staging stand-in; Let's Encrypt marks staging the same way. */
  public static final String STAGING_ISSUER = "CN=(STAGING) Suite Encrypt R1,O=Suite";

  /** A chain and its key, as PEM. */
  public record Pair(String chainPem, String keyPem, String serial, X509Certificate leaf) {}

  private PublicPems() {}

  public static Pair make(List<String> names, Instant notBefore, Instant notAfter, boolean staging) {
    try {
      KeyPair issuerKey = ec();
      // As the edge makes it: acme4j's key, written by acme4j (an EC key pair PEM).
      KeyPair leafKey = KeyPairUtils.createECKeyPair("secp256r1");
      X500Name issuer = new X500Name(staging ? STAGING_ISSUER : PRODUCTION_ISSUER);
      X509Certificate root =
          new JcaX509CertificateConverter()
              .getCertificate(
                  new JcaX509v3CertificateBuilder(
                          issuer,
                          BigInteger.valueOf(1),
                          Date.from(notBefore.minusSeconds(86400)),
                          Date.from(notAfter.plusSeconds(86400)),
                          issuer,
                          issuerKey.getPublic())
                      .addExtension(Extension.basicConstraints, true, new BasicConstraints(true))
                      .build(new JcaContentSignerBuilder("SHA256withECDSA").build(issuerKey.getPrivate())));
      GeneralName[] sans =
          names.stream().map(n -> new GeneralName(GeneralName.dNSName, n)).toArray(GeneralName[]::new);
      BigInteger serial = new BigInteger(120, new SecureRandom()).setBit(119);
      X509Certificate leaf =
          new JcaX509CertificateConverter()
              .getCertificate(
                  new JcaX509v3CertificateBuilder(
                          issuer,
                          serial,
                          Date.from(notBefore),
                          Date.from(notAfter),
                          new X500Name("CN=" + names.get(0)),
                          leafKey.getPublic())
                      .addExtension(Extension.subjectAlternativeName, false, new GeneralNames(sans))
                      .build(new JcaContentSignerBuilder("SHA256withECDSA").build(issuerKey.getPrivate())));
      StringWriter key = new StringWriter();
      KeyPairUtils.writeKeyPair(leafKey, key);
      return new Pair(pem(leaf) + pem(root), key.toString(), serial.toString(16), leaf);
    } catch (Exception e) {
      throw new IllegalStateException("could not make a stand-in certificate", e);
    }
  }

  /** Writes {@code pair} as {@code <dir>/current/lets-encrypt.{crt,key}}, replacing what is there. */
  /**
   * A self-signed leaf for {@code names}, as the bootstrap's placeholder on the edges' volume: its
   * issuer is its own subject, and the chain is the leaf alone.
   */
  public static Pair selfSigned(List<String> names) {
    try {
      KeyPair leafKey = KeyPairUtils.createECKeyPair("secp256r1");
      X500Name subject = new X500Name("CN=" + names.get(0));
      GeneralName[] sans =
          names.stream().map(n -> new GeneralName(GeneralName.dNSName, n)).toArray(GeneralName[]::new);
      BigInteger serial = new BigInteger(120, new SecureRandom()).setBit(119);
      Instant now = Instant.now();
      X509Certificate leaf =
          new JcaX509CertificateConverter()
              .getCertificate(
                  new JcaX509v3CertificateBuilder(
                          subject,
                          serial,
                          Date.from(now.minusSeconds(60)),
                          Date.from(now.plusSeconds(86400)),
                          subject,
                          leafKey.getPublic())
                      .addExtension(Extension.subjectAlternativeName, false, new GeneralNames(sans))
                      .build(new JcaContentSignerBuilder("SHA256withECDSA").build(leafKey.getPrivate())));
      StringWriter key = new StringWriter();
      KeyPairUtils.writeKeyPair(leafKey, key);
      return new Pair(pem(leaf), key.toString(), serial.toString(16), leaf);
    } catch (Exception e) {
      throw new IllegalStateException("could not make a placeholder certificate", e);
    }
  }

  public static void writeCurrent(Path dir, Pair pair) {
    try {
      Path current = dir.resolve("current");
      if (Files.isSymbolicLink(current)) {
        Files.delete(current);
      }
      Files.createDirectories(current);
      Files.writeString(current.resolve("lets-encrypt.crt"), pair.chainPem(), StandardCharsets.US_ASCII);
      Files.writeString(current.resolve("lets-encrypt.key"), pair.keyPem(), StandardCharsets.US_ASCII);
    } catch (IOException e) {
      throw new IllegalStateException(e);
    }
  }

  private static KeyPair ec() throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(new ECGenParameterSpec("secp256r1"));
    return generator.generateKeyPair();
  }

  private static String pem(Object value) throws IOException {
    StringWriter out = new StringWriter();
    try (JcaPEMWriter writer = new JcaPEMWriter(out)) {
      writer.writeObject(value);
    }
    return out.toString();
  }
}
