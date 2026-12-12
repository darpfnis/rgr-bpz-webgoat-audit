package kpi.fict.bpz.rgr.v2_jwt_algnone;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Вразливість 2 — прийняття непідписаного токена ("alg: none"). CWE-347.
 *
 * Сценарій атаки: зловмисник надсилає токен без підпису з user=Tom; вразливий
 * сервер довіряє claim-ам без верифікації.
 */
class V2JwtNoneAlgTest {

  @Test
  @DisplayName("На ВРАЗЛИВОМУ коді: непідписаний токен alg:none приймається як Tom")
  void exploit_onVulnerable_succeeds() {
    VulnerableRefreshTokenService target = new VulnerableRefreshTokenService();
    String forged = NoneAlgForger.forge("Tom");
    assertEquals("Tom", target.checkout(forged), "ВРАЗЛИВІСТЬ: непідписаний токен прийнято");
  }

  @Test
  @DisplayName("Регресія: на ВИПРАВЛЕНОМУ коді токен alg:none відхилено")
  void regression_onFixed_attackBlocked() {
    FixedRefreshTokenService target = new FixedRefreshTokenService();
    String forged = NoneAlgForger.forge("Tom");
    assertNull(target.checkout(forged), "непідписаний токен має бути відхилений");

    // Легітимний підписаний токен усе ще приймається.
    String legit = target.issueAccessToken("Jerry");
    assertEquals("Jerry", target.checkout(legit));
    assertNotEquals("Tom", target.checkout(legit));
  }
}
