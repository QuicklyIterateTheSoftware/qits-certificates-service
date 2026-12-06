package eu.wohlben.qits.certificates.control;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class SerialsTest {

  // The live serial of 2026-12-06: 35 hex digits; openssl prints the DER bytes, 0623F14E...
  static final String LIVE = "623f14e625db4adbeb0b7f40cea856549e5";

  @Test
  void theCanonicalFormIsLowerHexWithoutLeadingZeros() {
    BigInteger serial = new BigInteger(LIVE, 16);
    assertEquals(LIVE, Serials.canonical(serial));
    assertEquals("0" + LIVE.toUpperCase(), String.format("%036X", serial), "what tools print");
    assertEquals("1", Serials.canonical(BigInteger.ONE));
    assertEquals("ff", Serials.canonical(BigInteger.valueOf(-1)), "the unsigned bytes");
  }

  @Test
  void aWrittenSerialIsReadWhateverItsCaseOrLeadingZeros() {
    assertEquals(Optional.of(LIVE), Serials.parse("0" + LIVE.toUpperCase()));
    assertEquals(Optional.of(LIVE), Serials.parse("000" + LIVE));
    assertEquals(Optional.of("623f0"), Serials.parse("00:06:23:F0"));
    assertTrue(Serials.same("0" + LIVE.toUpperCase(), LIVE));
    assertFalse(Serials.same(LIVE, LIVE + "0"));
    assertFalse(Serials.same("not hex", "not hex"));
    assertEquals(Optional.empty(), Serials.parse(""));
    assertEquals(Optional.empty(), Serials.parse(null));
  }
}
