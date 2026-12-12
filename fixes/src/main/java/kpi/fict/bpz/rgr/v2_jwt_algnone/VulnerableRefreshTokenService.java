package kpi.fict.bpz.rgr.v2_jwt_algnone;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import javax.crypto.spec.SecretKeySpec;

/**
 * ВРАЗЛИВА реалізація (CWE-347: неперевірка криптографічного підпису;
 * прийняття алгоритму "alg: none").
 *
 * Відтворює дефект уроку JWTRefreshEndpoint: за збою строгої перевірки підпису
 * код «на всяк випадок» читає корисне навантаження без верифікації. Це дозволяє
 * зловмиснику надіслати токен із заголовком {"alg":"none"} і довільними claim-ами
 * (наприклад, user=Tom), який буде прийнято.
 */
public class VulnerableRefreshTokenService implements RefreshTokenService {

  static final SecretKeySpec KEY =
      new SecretKeySpec("bm5n3SkxCX4kKRy4________________".getBytes(StandardCharsets.UTF_8), "HmacSHA256");
  private static final ObjectMapper MAPPER = new ObjectMapper();

  @Override
  public String issueAccessToken(String user) {
    return Jwts.builder().claim("user", user).signWith(KEY, SignatureAlgorithm.HS256).compact();
  }

  @Override
  public String checkout(String token) {
    try {
      // Правильний шлях — сувора перевірка підпису.
      return (String)
          Jwts.parserBuilder().setSigningKey(KEY).build().parseClaimsJws(token).getBody().get("user");
    } catch (Exception strict) {
      // ВРАЗЛИВИЙ «запасний» шлях: довіра корисному навантаженню без перевірки підпису.
      try {
        String[] parts = token.split("\\.");
        if (parts.length >= 2) {
          byte[] payload = Base64.getUrlDecoder().decode(parts[1]);
          JsonNode node = MAPPER.readTree(new String(payload, StandardCharsets.UTF_8));
          if (node.has("user")) {
            return node.get("user").asText(); // прийнято БЕЗ перевірки підпису
          }
        }
      } catch (Exception ignored) {
        // ignore
      }
      return null;
    }
  }
}
