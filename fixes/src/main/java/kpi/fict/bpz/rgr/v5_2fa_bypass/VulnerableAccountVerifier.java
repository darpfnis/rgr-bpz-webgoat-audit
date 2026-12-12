package kpi.fict.bpz.rgr.v5_2fa_bypass;

import java.util.HashMap;
import java.util.Map;

/**
 * ВРАЗЛИВА реалізація (CWE-287: неналежна автентифікація; CWE-305: обхід
 * автентифікації за альтернативним маршрутом).
 *
 * Відтворює дефект уроку AccountVerificationHelper#verifyAccount: перевірка
 * відповідей побудована на негативних умовах {@code if (containsKey(q) && !equals) return false}.
 * Якщо надіслати рівно стільки пар, скільки очікується, але з ІНШИМИ іменами
 * ключів, усі перевірки {@code containsKey} хибні, жодна не спрацьовує, і метод
 * повертає {@code true} — підтвердження особи без знання правильних відповідей.
 */
public class VulnerableAccountVerifier implements AccountVerifier {

  private static final Integer VERIFY_USER_ID = 1223445;
  private static final Map<String, String> ANSWERS = new HashMap<>();

  static {
    ANSWERS.put("secQuestion0", "Dr. Watson");
    ANSWERS.put("secQuestion1", "Baker Street");
  }

  @Override
  public boolean verifyAccount(Integer userId, Map<String, String> submitted) {
    // Коротке замикання лише за кількістю відповідей.
    if (submitted.size() != ANSWERS.size()) {
      return false;
    }
    // Негативні перевірки: спрацьовують, ЛИШЕ якщо ключ присутній і відповідь хибна.
    if (submitted.containsKey("secQuestion0")
        && !submitted.get("secQuestion0").equals(ANSWERS.get("secQuestion0"))) {
      return false;
    }
    if (submitted.containsKey("secQuestion1")
        && !submitted.get("secQuestion1").equals(ANSWERS.get("secQuestion1"))) {
      return false;
    }
    return true; // ВРАЗЛИВІСТЬ: сторонні ключі обминають обидві перевірки
  }
}
