package kpi.fict.bpz.rgr.v2_jwt_algnone;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import javax.crypto.SecretKey;

/**
 * ВИПРАВЛЕНА реалізація.
 *
 * Захід: токен приймається ВИКЛЮЧНО через {@code parseClaimsJws} із обов'язковою
 * перевіркою підпису наданим ключем. «Запасного» шляху без верифікації немає,
 * тож токени з "alg: none" чи з чужим підписом відхиляються (JwtException).
 */
public class FixedRefreshTokenService implements RefreshTokenService {

  private final SecretKey key = Keys.secretKeyFor(io.jsonwebtoken.SignatureAlgorithm.HS256);

  @Override
  public String issueAccessToken(String user) {
    return Jwts.builder().claim("user", user).signWith(key).compact();
  }

  @Override
  public String checkout(String token) {
    try {
      return (String)
          Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token).getBody().get("user");
    } catch (Exception e) {
      return null; // недійсний підпис / alg:none — відмова
    }
  }
}
