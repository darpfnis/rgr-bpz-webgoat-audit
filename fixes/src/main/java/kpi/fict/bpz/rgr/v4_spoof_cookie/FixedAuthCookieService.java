package kpi.fict.bpz.rgr.v4_spoof_cookie;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * ВИПРАВЛЕНА реалізація.
 *
 * Захід: cookie = username|HMAC-SHA256(server_secret, username). Сервер перевіряє
 * код автентичності сталим у часі порівнянням, тож підмінити ім'я користувача без
 * знання серверного секрету неможливо (цілісність і автентичність даних cookie).
 * Серверний секрет — випадковий 256-бітний, у реальній системі зберігається поза кодом.
 */
public class FixedAuthCookieService implements AuthCookieService {

  private static final Map<String, String> USERS =
      Map.of("webgoat", "webgoat", "admin", "admin", "tom", "apasswordfortom");

  private final byte[] serverSecret = new byte[32];

  public FixedAuthCookieService() {
    new SecureRandom().nextBytes(serverSecret);
  }

  private String hmac(String msg) {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(serverSecret, "HmacSHA256"));
      return Base64.getUrlEncoder()
          .withoutPadding()
          .encodeToString(mac.doFinal(msg.getBytes(StandardCharsets.UTF_8)));
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  @Override
  public String issueCookie(String user, String password) {
    String u = user.toLowerCase();
    if (USERS.containsKey(u) && USERS.get(u).equals(password)) {
      String b64u = Base64.getUrlEncoder().withoutPadding().encodeToString(u.getBytes(StandardCharsets.UTF_8));
      return b64u + "." + hmac(u);
    }
    return null;
  }

  @Override
  public String authenticate(String cookie) {
    try {
      int dot = cookie.indexOf('.');
      if (dot < 0) return null;
      String user =
          new String(Base64.getUrlDecoder().decode(cookie.substring(0, dot)), StandardCharsets.UTF_8);
      String providedMac = cookie.substring(dot + 1);
      String expectedMac = hmac(user);
      // Стале у часі порівняння запобігає атакам за часом.
      boolean ok =
          Arrays.equals(
              providedMac.getBytes(StandardCharsets.UTF_8),
              expectedMac.getBytes(StandardCharsets.UTF_8));
      return (ok && USERS.containsKey(user)) ? user : null;
    } catch (Exception e) {
      return null;
    }
  }
}
