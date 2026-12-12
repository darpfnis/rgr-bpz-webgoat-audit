package kpi.fict.bpz.rgr.v4_spoof_cookie;

import java.util.Map;
import org.apache.commons.lang3.RandomStringUtils;

/**
 * ВРАЗЛИВА реалізація (CWE-565: покладання на cookie без перевірки цілісності;
 * CWE-807: рішення на основі ненадійних даних).
 *
 * Cookie автентифікації = оборотне кодування імені користувача (клас EncDec).
 * Підпису/коду автентичності немає, тож пред'явлений cookie довіряють повністю.
 */
public class VulnerableAuthCookieService implements AuthCookieService {

  // Паролі облікових записів стенда (як у Map users уроку SpoofCookieAssignment).
  private static final Map<String, String> USERS =
      Map.of("webgoat", "webgoat", "admin", "admin", "tom", "apasswordfortom");

  // «Сіль» генерується один раз і вважається секретною — але вона оборотна (див. атаку).
  final String salt = RandomStringUtils.randomAlphabetic(10);

  @Override
  public String issueCookie(String user, String password) {
    String u = user.toLowerCase();
    if (USERS.containsKey(u) && USERS.get(u).equals(password)) {
      return WeakCookieCodec.encode(u, salt);
    }
    return null;
  }

  @Override
  public String authenticate(String cookie) {
    try {
      String user = WeakCookieCodec.decode(cookie, salt).toLowerCase();
      return USERS.containsKey(user) ? user : null; // жодної перевірки цілісності
    } catch (Exception e) {
      return null;
    }
  }
}
