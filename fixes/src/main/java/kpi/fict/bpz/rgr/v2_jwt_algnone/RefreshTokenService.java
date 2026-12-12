package kpi.fict.bpz.rgr.v2_jwt_algnone;

/** Контракт перевірки токена оновлення (урок JWT refresh у WebGoat, маршрут /JWT/refresh/checkout). */
public interface RefreshTokenService {

  /** Випускає підписаний токен доступу для користувача. */
  String issueAccessToken(String user);

  /** Перевіряє токен і повертає ім'я користувача або {@code null}, якщо токен недійсний. */
  String checkout(String token);
}
