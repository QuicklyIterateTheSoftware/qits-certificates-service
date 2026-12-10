package eu.wohlben.qits.certificates.publiccert;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

/** Which names a certificate on the 443 listener must cover (qits-3258). */
class OwnPublicCertificateTest {

  @Test
  void aWildcardCoversOneLabelOnly() {
    List<String> names = List.of("example.test", "*.qits.example.test");
    assertTrue(OwnPublicCertificate.covers(names, "certificates.qits.example.test"));
    assertTrue(OwnPublicCertificate.covers(names, "Example.Test"));
    assertFalse(OwnPublicCertificate.covers(names, "a.b.qits.example.test"));
    assertFalse(OwnPublicCertificate.covers(names, "qits.example.test"));
    assertFalse(OwnPublicCertificate.covers(names, "other.test"));
  }
}
