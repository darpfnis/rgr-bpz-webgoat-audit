package kpi.fict.bpz.rgr.v1_jwt_weakkey;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Вразливість 1 — слабкий (словниковий) ключ підпису JWT. CWE-321 / CWE-326.
 *
 * Сценарій атаки: зловмисник отримує легітимний токен звичайного користувача,
 * офлайн підбирає ключ за словником і підписує власний токен із admin=true.
 */
class V1WeakJwtKeyTest {

  @Test
  @DisplayName("На ВРАЗЛИВОМУ коді: словниковий ключ підбирається, підробка admin-токена вдається")
  void exploit_onVulnerable_succeeds() {
    VulnerableVoteTokenService target = new VulnerableVoteTokenService();

    // 1. Зловмисник захоплює звичайний токен (admin=false).
    String captured = target.issueUserToken("Tom");
    assertFalse(target.resetAllowed(captured), "звичайний токен не має прав admin");

    // 2. Офлайн-підбір ключа за словником.
    String cracked = JwtKeyCracker.crackSecret(captured);
    assertNotNull(cracked, "ключ має підбиратися за словником");

    // 3. Підробка admin-токена і його прийняття сервером — вразливість підтверджено.
    String forged = JwtKeyCracker.forgeAdminToken(cracked, "Tom");
    assertTrue(target.resetAllowed(forged), "ВРАЗЛИВІСТЬ: підроблений admin-токен прийнято");
  }

  @Test
  @DisplayName("Регресія: на ВИПРАВЛЕНОМУ коді ключ не підбирається, підробка admin-токена відхилена")
  void regression_onFixed_attackBlocked() {
    FixedVoteTokenService target = new FixedVoteTokenService();

    String captured = target.issueUserToken("Tom");

    // Підбір за словником більше не дає ключа (ключ — 256-бітний випадковий).
    assertNull(JwtKeyCracker.crackSecret(captured), "випадковий ключ не має підбиратися словником");

    // Навіть якщо зловмисник навмання підпише admin-токен словниковим ключем — його відхилено.
    String forged = JwtKeyCracker.forgeAdminToken("victory", "Tom");
    assertFalse(target.resetAllowed(forged), "підроблений токен має бути відхилений");
  }
}
