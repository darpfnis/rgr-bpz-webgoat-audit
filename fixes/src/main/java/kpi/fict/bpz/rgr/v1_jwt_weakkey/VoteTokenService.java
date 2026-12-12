package kpi.fict.bpz.rgr.v1_jwt_weakkey;

/**
 * Контракт сервісу голосування WebGoat (урок JWT, маршрут /JWT/votings).
 * Токен несе ролі користувача; скидання голосів дозволено лише адміністратору.
 */
public interface VoteTokenService {

  /** Випускає підписаний токен для користувача (admin=false за замовчуванням). */
  String issueUserToken(String user);

  /** Чи дозволяє пред'явлений токен операцію "reset" (потрібна роль admin). */
  boolean resetAllowed(String token);
}
