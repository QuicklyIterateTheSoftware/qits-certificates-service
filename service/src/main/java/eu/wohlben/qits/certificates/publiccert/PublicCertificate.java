package eu.wohlben.qits.certificates.publiccert;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator;

/**
 * One public certificate with its key, as read from a store generation ({@code
 * lets-encrypt.crt}, the leaf then its intermediates, and {@code lets-encrypt.key}).
 *
 * <p>{@link #toString()} never prints the key.
 *
 * @param serial the leaf's serial, lower-case hex
 * @param names the leaf's DNS names, in certificate order
 * @param certificatePem the leaf, one PEM block
 * @param chainPem the leaf and its intermediates
 * @param keyPem the private key as PKCS#8 PEM
 * @param temporary whether the platform CA signed it: the temporary certificate this service
 *     serves until a Let's Encrypt one exists ({@link #isTemporary(String)})
 */
public record PublicCertificate(
    String serial,
    List<String> names,
    Instant notBefore,
    Instant notAfter,
    String issuer,
    boolean staging,
    String certificatePem,
    String chainPem,
    String keyPem,
    PrivateKey key,
    X509Certificate[] chain,
    boolean temporary) {

  static final String CERTIFICATE_FILE = "lets-encrypt.crt";
  static final String KEY_FILE = "lets-encrypt.key";

  /** The certificate in {@code dir/current}, or empty when there is none. */
  static Optional<PublicCertificate> current(Path dir) throws IOException, GeneralSecurityException {
    Path current = dir.resolve("current");
    if (!Files.isRegularFile(current.resolve(CERTIFICATE_FILE))
        || !Files.isRegularFile(current.resolve(KEY_FILE))) {
      return Optional.empty();
    }
    return Optional.of(
        of(
            Files.readString(current.resolve(CERTIFICATE_FILE), StandardCharsets.US_ASCII),
            Files.readString(current.resolve(KEY_FILE), StandardCharsets.US_ASCII)));
  }

  /**
   * Parses a chain and its key.
   *
   * @throws GeneralSecurityException when the chain is empty or the key is not the leaf's
   */
  static PublicCertificate of(String chainPem, String keyPem)
      throws IOException, GeneralSecurityException {
    X509Certificate[] chain = chain(chainPem);
    if (chain.length == 0) {
      throw new GeneralSecurityException("the certificate file holds no certificate");
    }
    KeyPair pair = keyPair(keyPem);
    if (!Arrays.equals(chain[0].getPublicKey().getEncoded(), pair.getPublic().getEncoded())) {
      throw new GeneralSecurityException("the key is not the certificate's");
    }
    return of(chain, pair.getPrivate());
  }

  /**
   * Parses the deployer's files ({@code QITS_TLS_CERT_FILE}, {@code QITS_TLS_KEY_FILE}): the key
   * is a bare PKCS#8 PEM ({@code BEGIN PRIVATE KEY}), EC or RSA, or a key pair PEM as the store
   * writes it. The store itself keeps refusing a bare key ({@link #keyPair}).
   *
   * @throws GeneralSecurityException when the chain is empty or the key is not the leaf's
   */
  static PublicCertificate ofDeployerFiles(String chainPem, String keyPem)
      throws IOException, GeneralSecurityException {
    X509Certificate[] chain = chain(chainPem);
    if (chain.length == 0) {
      throw new GeneralSecurityException("the certificate file holds no certificate");
    }
    PrivateKey key = anyKey(keyPem);
    if (!signsFor(key, chain[0])) {
      throw new GeneralSecurityException("the key is not the certificate's");
    }
    return of(chain, key);
  }

  private static PublicCertificate of(X509Certificate[] chain, PrivateKey privateKey)
      throws IOException, GeneralSecurityException {
    X509Certificate leaf = chain[0];
    String issuer = leaf.getIssuerX500Principal().getName();
    StringBuilder chainText = new StringBuilder();
    for (X509Certificate certificate : chain) {
      chainText.append(pem(certificate));
    }
    return new PublicCertificate(
        eu.wohlben.qits.certificates.control.Serials.canonical(leaf.getSerialNumber()),
        dnsNames(leaf),
        leaf.getNotBefore().toInstant(),
        leaf.getNotAfter().toInstant(),
        issuer,
        isStaging(issuer),
        pem(leaf),
        chainText.toString(),
        pkcs8(privateKey),
        privateKey,
        chain,
        isTemporary(issuer));
  }

  /** The common name every platform CA anchor carries: {@code CN=qits platform CA <env> <yyyy-MM>}. */
  static final String PLATFORM_CA_CN = "CN=qits platform CA ";

  /**
   * Whether {@code issuer} is a platform CA anchor, so the certificate is the temporary one
   * (qits-3257, owner design 2026-12-07). Let's Encrypt never issues under that name.
   */
  public static boolean isTemporary(String issuer) {
    if (issuer == null) {
      return false;
    }
    for (String rdn : issuer.split(",")) {
      if (rdn.strip().startsWith(PLATFORM_CA_CN)) {
        return true;
      }
    }
    return false;
  }

  /** Let's Encrypt's staging issuers carry "(STAGING)" in their names. */
  static boolean isStaging(String issuer) {
    return issuer.toUpperCase(Locale.ROOT).contains("STAGING");
  }

  /** Whether every name in {@code wanted} is on this certificate. */
  boolean covers(Collection<String> wanted) {
    return names.containsAll(wanted);
  }

  static X509Certificate[] chain(String pem) throws GeneralSecurityException {
    Collection<? extends java.security.cert.Certificate> all =
        CertificateFactory.getInstance("X.509")
            .generateCertificates(new ByteArrayInputStream(pem.getBytes(StandardCharsets.US_ASCII)));
    return all.stream().map(X509Certificate.class::cast).toArray(X509Certificate[]::new);
  }

  static KeyPair keyPair(String pem) throws IOException, GeneralSecurityException {
    try (PEMParser parser = new PEMParser(new StringReader(pem))) {
      Object read = parser.readObject();
      JcaPEMKeyConverter converter = new JcaPEMKeyConverter();
      if (read instanceof PEMKeyPair pair) {
        return converter.getKeyPair(pair);
      }
      if (read instanceof PrivateKeyInfo info) {
        throw new GeneralSecurityException(
            "the key file holds a bare PKCS#8 key; the store writes a key pair");
      }
      throw new GeneralSecurityException("the key file holds no key pair");
    }
  }

  /** A private key from a bare PKCS#8 PEM or a key pair PEM. */
  static PrivateKey anyKey(String pem) throws IOException, GeneralSecurityException {
    try (PEMParser parser = new PEMParser(new StringReader(pem))) {
      Object read = parser.readObject();
      JcaPEMKeyConverter converter = new JcaPEMKeyConverter();
      if (read instanceof PEMKeyPair pair) {
        return converter.getKeyPair(pair).getPrivate();
      }
      if (read instanceof PrivateKeyInfo info) {
        return converter.getPrivateKey(info);
      }
      throw new GeneralSecurityException("the key file holds no private key");
    }
  }

  /** Whether {@code key} signs what {@code leaf}'s public key verifies. */
  static boolean signsFor(PrivateKey key, X509Certificate leaf) throws GeneralSecurityException {
    String algorithm =
        switch (key.getAlgorithm()) {
          case "EC", "ECDSA" -> "SHA256withECDSA";
          case "RSA" -> "SHA256withRSA";
          default -> throw new GeneralSecurityException("unsupported key " + key.getAlgorithm());
        };
    if (!key.getAlgorithm().replace("ECDSA", "EC").equals(leaf.getPublicKey().getAlgorithm().replace("ECDSA", "EC"))) {
      return false;
    }
    byte[] probe = "qits-certificates key check".getBytes(StandardCharsets.US_ASCII);
    java.security.Signature signer = java.security.Signature.getInstance(algorithm);
    signer.initSign(key);
    signer.update(probe);
    byte[] signature = signer.sign();
    java.security.Signature verifier = java.security.Signature.getInstance(algorithm);
    verifier.initVerify(leaf.getPublicKey());
    verifier.update(probe);
    return verifier.verify(signature);
  }

  static List<String> dnsNames(X509Certificate leaf) throws GeneralSecurityException {
    Collection<List<?>> alternatives = leaf.getSubjectAlternativeNames();
    List<String> names = new ArrayList<>();
    if (alternatives != null) {
      for (List<?> entry : alternatives) {
        if (Integer.valueOf(2).equals(entry.get(0))) {
          names.add(entry.get(1).toString());
        }
      }
    }
    return List.copyOf(names);
  }

  static String pem(Object value) throws IOException {
    StringWriter out = new StringWriter();
    try (JcaPEMWriter writer = new JcaPEMWriter(out)) {
      writer.writeObject(value);
    }
    return out.toString();
  }

  static String pkcs8(PrivateKey key) throws IOException {
    return pem(new JcaPKCS8Generator(key, null));
  }

  @Override
  public String toString() {
    return "PublicCertificate[serial="
        + serial
        + ", names="
        + names
        + ", notAfter="
        + notAfter
        + ", staging="
        + staging
        + ", temporary="
        + temporary
        + "]";
  }
}
