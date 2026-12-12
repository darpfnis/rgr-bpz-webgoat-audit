package kpi.fict.bpz.rgr.v4_spoof_cookie;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Вразливість 4 — підробка cookie автентифікації. CWE-565 / CWE-807 / CWE-302.
 *
 * Сценарій атаки: зловмисник входить як webgoat, отримує cookie, розкриває
 * «сіль» оборотного кодування й підробляє cookie користувача tom.
 */
class V4SpoofCookieTest {

  @Test
  @DisplayName("На ВРАЗЛИВОМУ коді: cookie для tom підроблено й прийнято")
  void exploit_onVulnerable_succeeds() {
    VulnerableAuthCookieService target = new VulnerableAuthCookieService();

    // 1. Легітимний вхід власним записом.
    String myCookie = target.issueCookie("webgoat", "webgoat");
    assertEquals("webgoat", target.authenticate(myCookie));

    // 2. Підробка cookie для tom (знаючи лише власний cookie й власне ім'я).
    String forged = CookieForger.forge(myCookie, "webgoat", "tom");

    // 3. Сервер приймає підроблений cookie як tom — вразливість підтверджено.
    assertEquals("tom", target.authenticate(forged), "ВРАЗЛИВІСТЬ: підроблений cookie прийнято як tom");
  }

  @Test
  @DisplayName("Регресія: на ВИПРАВЛЕНОМУ коді підроблений cookie відхилено")
  void regression_onFixed_attackBlocked() {
    FixedAuthCookieService target = new FixedAuthCookieService();

    String myCookie = target.issueCookie("webgoat", "webgoat");
    assertEquals("webgoat", target.authenticate(myCookie));

    // Та сама техніка підробки над вразливим форматом не дає чинного HMAC.
    String forged = CookieForger.forge(myCookie, "webgoat", "tom");
    assertNull(target.authenticate(forged), "підроблений cookie має бути відхилений");
    assertNotEquals("tom", target.authenticate(forged));
  }
}
