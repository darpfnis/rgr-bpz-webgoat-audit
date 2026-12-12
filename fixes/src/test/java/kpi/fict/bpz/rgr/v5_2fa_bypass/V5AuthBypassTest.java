package kpi.fict.bpz.rgr.v5_2fa_bypass;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Вразливість 5 — обхід підтвердження особи (2FA/секретні питання). CWE-287 / CWE-305.
 *
 * Сценарій атаки: зловмисник надсилає рівно дві відповіді, але з іншими іменами
 * параметрів; негативні перевірки обминаються й особу «підтверджено».
 */
class V5AuthBypassTest {

  private static final Integer VICTIM = 1223445;

  @Test
  @DisplayName("На ВРАЗЛИВОМУ коді: сторонні ключі обминають перевірку — особу підтверджено")
  void exploit_onVulnerable_succeeds() {
    VulnerableAccountVerifier target = new VulnerableAccountVerifier();

    // Відповіді з «неправильними» іменами ключів (обхід), значення довільні.
    Map<String, String> attack = Map.of("foo", "whatever", "bar", "whatever");
    assertTrue(target.verifyAccount(VICTIM, attack), "ВРАЗЛИВІСТЬ: особу підтверджено без правильних відповідей");

    // Для повноти: правильні ключі з хибними відповідями коректно відхиляються.
    assertFalse(target.verifyAccount(VICTIM, Map.of("secQuestion0", "x", "secQuestion1", "y")));
  }

  @Test
  @DisplayName("Регресія: на ВИПРАВЛЕНОМУ коді обхід не працює, приймаються лише правильні відповіді")
  void regression_onFixed_attackBlocked() {
    FixedAccountVerifier target = new FixedAccountVerifier();

    // Той самий обхід сторонніми ключами тепер відхилено.
    assertFalse(
        target.verifyAccount(VICTIM, Map.of("foo", "whatever", "bar", "whatever")),
        "обхід сторонніми ключами має бути відхилений");

    // Хибні відповіді на правильні питання — відмова.
    assertFalse(target.verifyAccount(VICTIM, Map.of("secQuestion0", "x", "secQuestion1", "y")));

    // Лише коректні відповіді дають підтвердження.
    assertTrue(
        target.verifyAccount(VICTIM, Map.of("secQuestion0", "Dr. Watson", "secQuestion1", "Baker Street")));
  }
}
