package kpi.fict.bpz.rgr.v5_2fa_bypass;

import java.util.HashMap;
import java.util.Map;

/**
 * ВИПРАВЛЕНА реалізація.
 *
 * Захід: позитивна перевірка (allowlist) — підтвердження вимагає, щоб БУЛИ наявні
 * саме всі очікувані питання й КОЖНА відповідь збігалася з еталонною. Будь-який
 * сторонній або відсутній ключ, як і хибна відповідь, дають відмову.
 */
public class FixedAccountVerifier implements AccountVerifier {

  private static final Integer VERIFY_USER_ID = 1223445;
  private static final Map<String, String> ANSWERS = new HashMap<>();

  static {
    ANSWERS.put("secQuestion0", "Dr. Watson");
    ANSWERS.put("secQuestion1", "Baker Street");
  }

  @Override
  public boolean verifyAccount(Integer userId, Map<String, String> submitted) {
    if (!VERIFY_USER_ID.equals(userId)) {
      return false;
    }
    // Набір ключів має точно збігатися з очікуваним.
    if (!submitted.keySet().equals(ANSWERS.keySet())) {
      return false;
    }
    // Кожна відповідь має бути присутня й правильна (позитивна умова).
    for (Map.Entry<String, String> expected : ANSWERS.entrySet()) {
      String given = submitted.get(expected.getKey());
      if (given == null || !given.equals(expected.getValue())) {
        return false;
      }
    }
    return true;
  }
}
