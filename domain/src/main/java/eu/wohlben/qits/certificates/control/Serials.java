package eu.wohlben.qits.certificates.control;

import java.math.BigInteger;
import java.util.Locale;
import java.util.Optional;

/**
 * The ONE text form of a certificate serial everywhere this service writes or compares one: the
 * lower-case hex of the serial's unsigned big-endian bytes with no leading zero digits (Java {@code
 * serialNumber.toString(16)}, Go {@code strings.ToLower(cert.SerialNumber.Text(16))}). Tools such
 * as openssl print the DER bytes, with a leading zero and in upper case; consumers must derive the
 * serial from the certificate as above, never from tool output.
 */
public final class Serials {

  private Serials() {}

  /** The canonical text of {@code serial}. */
  public static String canonical(BigInteger serial) {
    BigInteger unsigned = serial.signum() < 0 ? new BigInteger(1, serial.toByteArray()) : serial;
    return unsigned.toString(16);
  }

  /**
   * The canonical text of a serial a caller wrote in hex, whatever its case or leading zeros
   * (colons between bytes are allowed too); empty when it is not hex.
   */
  public static Optional<String> parse(String written) {
    if (written == null) {
      return Optional.empty();
    }
    String hex = written.strip().replace(":", "").toLowerCase(Locale.ROOT);
    if (hex.isEmpty() || !hex.matches("[0-9a-f]+")) {
      return Optional.empty();
    }
    return Optional.of(canonical(new BigInteger(hex, 16)));
  }

  /** Whether two written serials are the same serial. */
  public static boolean same(String a, String b) {
    Optional<String> left = parse(a);
    return left.isPresent() && left.equals(parse(b));
  }
}
