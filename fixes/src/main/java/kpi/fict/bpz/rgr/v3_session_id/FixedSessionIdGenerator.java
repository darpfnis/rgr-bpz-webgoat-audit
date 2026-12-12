package kpi.fict.bpz.rgr.v3_session_id;

import java.security.SecureRandom;
import java.util.Base64;

/**
 * ВИПРАВЛЕНА реалізація.
 *
 * Захід: ідентифікатор сесії — 128 біт із криптографічно стійкого генератора
 * {@link SecureRandom}, закодовані base64url. Значення не має послідовної чи
 * часової структури, тож його не можна передбачити зі спостереженого сусіднього
 * ідентифікатора (рекомендація OWASP Session Management: ≥128 біт ентропії, CSPRNG).
 */
public class FixedSessionIdGenerator implements SessionIdGenerator {

  private final SecureRandom random = new SecureRandom();

  @Override
  public String next() {
    byte[] buf = new byte[16]; // 128 біт
    random.nextBytes(buf);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(buf);
  }
}
