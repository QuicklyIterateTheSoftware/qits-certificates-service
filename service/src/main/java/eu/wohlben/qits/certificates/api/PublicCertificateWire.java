package eu.wohlben.qits.certificates.api;

import eu.wohlben.qits.certificates.publiccert.Holders;
import eu.wohlben.qits.certificates.publiccert.PublicCertificate;
import java.time.Instant;
import org.eclipse.microprofile.openapi.annotations.media.Schema;
import java.util.List;

/** The public certificate APIs' bodies (qits-3257, contracts A1 and A2). */
public final class PublicCertificateWire {

  private PublicCertificateWire() {}

  /**
   * A1: the public certificate WITH its key. Served only on the 8443 TLS listener.
   *
   * @param serial the canonical serial text: lower-case hex of the serial's unsigned big-endian
   *     bytes with no leading zero digits (Java {@code serialNumber.toString(16)}, Go {@code
   *     strings.ToLower(cert.SerialNumber.Text(16))}); never derive it from tool output, which
   *     prints the DER bytes with leading zeros and in upper case
   * @param certificate the leaf, one PEM block
   * @param chain the leaf and its intermediates
   * @param key the private key, PKCS#8 PEM
   * @param temporary true for the temporary certificate the platform CA signed, served until a
   *     Let's Encrypt one exists (qits-3257, added): only platform services and the CLI trust it
   */
  public record PublicCertificateDto(
      String kind,
      @Schema(
              description =
                  "Canonical serial: lower-case hex of the unsigned big-endian bytes, no leading"
                      + " zero digits (Java serialNumber.toString(16), Go"
                      + " strings.ToLower(cert.SerialNumber.Text(16))). Derive it from the"
                      + " certificate the same way, never from tool output.",
              examples = "623f14e625db4adbeb0b7f40cea856549e5")
          String serial,
      List<String> names,
      Instant notBefore,
      Instant notAfter,
      String issuer,
      boolean staging,
      String certificate,
      String chain,
      String key,
      @Schema(
              description =
                  "True for the temporary certificate: signed by the platform CA (issuer), served"
                      + " until a Let's Encrypt certificate exists. Only platform services and the"
                      + " qits CLI trust it; browsers and clients outside the platform do not.")
          boolean temporary) {

    static PublicCertificateDto of(PublicCertificate held) {
      return new PublicCertificateDto(
          "public",
          held.serial(),
          held.names(),
          held.notBefore(),
          held.notAfter(),
          held.issuer(),
          held.staging(),
          held.certificatePem(),
          held.chainPem(),
          held.keyPem(),
          held.temporary());
    }

    @Override
    public String toString() {
      return "PublicCertificateDto[serial=" + serial + "]";
    }
  }

  /** One holder: who fetched which serial last, and when. */
  public record HolderDto(String holder, String serial, Instant seenAt) {

    static HolderDto of(Holders.Holder holder) {
      return new HolderDto(holder.holder(), holder.serial(), holder.seenAt());
    }
  }

  /**
   * A2: the public certificate's status, without the key. Every field but {@code mode} and {@code
   * holders} is null while no certificate is held.
   *
   * @param mode always {@code writer} (follower mode is gone; the field stays for its readers)
   * @param temporary whether the certificate served is the temporary platform-CA one (added)
   */
  public record PublicCertificateStatusDto(
      String serial,
      List<String> names,
      Instant notBefore,
      Instant notAfter,
      Boolean staging,
      String mode,
      List<HolderDto> holders,
      Boolean temporary) {}
}
