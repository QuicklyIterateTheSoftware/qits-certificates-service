package eu.wohlben.qits.certificates.ingress;

import java.io.StringWriter;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/**
 * The certificate files the deployer hands over for {@code tls: wildcard}, written by the test in
 * the deployer's format: the leaf then its issuer as PEM, and the key as a bare PKCS#8 PEM ({@code
 * BEGIN PRIVATE KEY}), never the store's key-pair format. A {@code *.qits.example.test} pair,
 * replaceable while the service runs.
 */
public final class TlsFiles {

  public final Path cert;
  public final Path key;

  public TlsFiles(Path directory) {
    this.cert = directory.resolve("lets-encrypt.crt");
    this.key = directory.resolve("lets-encrypt.key");
  }

  /** Write a fresh EC pair with this serial number, key first, as a renewal does. */
  public BigInteger write(long serial) throws Exception {
    return write(serial, "EC");
  }

  /** Write a fresh pair with this serial number and key algorithm ({@code EC} or {@code RSA}). */
  public BigInteger write(long serial, String algorithm) throws Exception {
    KeyPair issuer = keys("EC");
    KeyPair keys = keys(algorithm);
    Instant now = Instant.now();
    X500Name issuerName = new X500Name("CN=Test Deployer Issuer");
    X509Certificate issuerCertificate =
        new JcaX509CertificateConverter()
            .getCertificate(
                new JcaX509v3CertificateBuilder(
                        issuerName,
                        BigInteger.valueOf(1000 + serial),
                        Date.from(now.minus(Duration.ofDays(2))),
                        Date.from(now.plus(Duration.ofDays(90))),
                        issuerName,
                        issuer.getPublic())
                    .addExtension(Extension.basicConstraints, true, new BasicConstraints(true))
                    .build(new JcaContentSignerBuilder("SHA256withECDSA").build(issuer.getPrivate())));
    BigInteger number = BigInteger.valueOf(serial);
    X509Certificate certificate =
        new JcaX509CertificateConverter()
            .getCertificate(
                new JcaX509v3CertificateBuilder(
                        issuerName,
                        number,
                        Date.from(now.minus(Duration.ofDays(1))),
                        Date.from(now.plus(Duration.ofDays(30))),
                        new X500Name("CN=*.qits.example.test"),
                        keys.getPublic())
                    .addExtension(
                        Extension.subjectAlternativeName,
                        false,
                        new GeneralNames(new GeneralName(GeneralName.dNSName, "*.qits.example.test")))
                    .build(new JcaContentSignerBuilder("SHA256withECDSA").build(issuer.getPrivate())));
    Files.writeString(key, pem(new JcaPKCS8Generator(keys.getPrivate(), null)));
    Files.writeString(cert, pem(certificate) + pem(issuerCertificate));
    return number;
  }

  private static KeyPair keys(String algorithm) throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance(algorithm, new BouncyCastleProvider());
    if ("EC".equals(algorithm)) {
      generator.initialize(new ECGenParameterSpec("secp256r1"));
    } else {
      generator.initialize(2048);
    }
    return generator.generateKeyPair();
  }

  private static String pem(Object object) throws Exception {
    StringWriter out = new StringWriter();
    try (JcaPEMWriter writer = new JcaPEMWriter(out)) {
      writer.writeObject(object);
    }
    return out.toString();
  }
}
