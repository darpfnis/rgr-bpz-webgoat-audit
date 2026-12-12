package kpi.fict.bpz.rgr.v1_jwt_weakkey;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import javax.crypto.SecretKey;

/**
 * ВИПРАВЛЕНА реалізація.
 *
 * Захід: ключ підпису генерується як 256-бітний випадковий (CSPRNG) через
 * {@link Keys#secretKeyFor}, тож він не виводиться зі словника й не підбирається
 * офлайн. Перевірка підпису лишається обов'язковою ({@code parseClaimsJws}),
 * тому токен, підписаний будь-яким чужим ключем, відхиляється.
 */
public class FixedVoteTokenService implements VoteTokenService {

  // Випадковий 256-бітний ключ (у реальній системі — зі сховища секретів, не в коді).
  private final SecretKey key = Keys.secretKeyFor(io.jsonwebtoken.SignatureAlgorithm.HS256);

  @Override
  public String issueUserToken(String user) {
    return Jwts.builder()
        .claim("user", user)
        .claim("admin", "false")
        .signWith(key)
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
