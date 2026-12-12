package kpi.fict.bpz.rgr.v4_spoof_cookie;

/** Контракт автентифікації за cookie (урок Spoof an Authentication Cookie у WebGoat). */
public interface AuthCookieService {

  /** Видає cookie автентифікації для користувача після перевірки пароля. */
  String issueCookie(String user, String password);

  /** Повертає ім'я користувача за пред'явленим cookie або {@code null}. */
  String authenticate(String cookie);
}
