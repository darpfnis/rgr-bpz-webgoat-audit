package kpi.fict.bpz.rgr.v1_jwt_weakkey;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import javax.crypto.spec.SecretKeySpec;

/**
 * ВРАЗЛИВА реалізація (CWE-321: використання жорстко закодованого / низькоентропійного
 * криптографічного ключа; CWE-326: недостатня стійкість ключа).
 *
 * Відтворює дефект уроку JWTVotesEndpoint у WebGoat: токени підписуються ключем,
 * похідним від словникового слова ("victory"). Такий ключ підбирається офлайн
 * (brute force за словником), після чого зловмисник підписує власний токен із
 * роллю admin. Оригінал WebGoat використовував jjwt 0.9, що дозволяв ключі < 256 біт;
 * щоб працювати із сучасним jjwt 0.11, слово доповнюється пробілами до 32 байтів —
 * ентропія від цього не зростає, тож вразливість зберігається.
 */
public class VulnerableVoteTokenService implements VoteTokenService {

  /** Секрет узято зі словникового переліку — саме так, як у WebGoat. */
  static final String SECRET_WORD = "victory";

  /** Доповнення слабкого слова до 32 байтів (не додає ентропії). */
  static SecretKeySpec keyFrom(String word) {
    byte[] raw = Arrays.copyOf(word.getBytes(StandardCharsets.UTF_8), 32);
    return new SecretKeySpec(raw, "HmacSHA256");
  }

  private final SecretKeySpec key = keyFrom(SECRET_WORD);

  @Override
  public String issueUserToken(String user) {
    return Jwts.builder()
        .claim("user", user)
        .claim("admin", "false")
        .signWith(key, SignatureAlgorithm.HS256)
        .compact();
  }

  @Override
  public boolean resetAllowed(String token) {
    try {
      Claims claims =
          Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token).getBody();
      return Boolean.parseBoolean(String.valueOf(claims.get("admin")));
    } catch (Exception e) {
      return false;
    }
  }
}
