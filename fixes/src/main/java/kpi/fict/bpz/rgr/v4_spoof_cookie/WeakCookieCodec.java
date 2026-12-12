package kpi.fict.bpz.rgr.v4_spoof_cookie;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Слабке кодування cookie з уроку WebGoat (клас EncDec): reverse → hex → base64,
 * до значення додано сталу «сіль». Це ОБОРОТНЕ кодування без контролю цілісності,
 * тож будь-хто може розкодувати cookie, підмінити ім'я користувача й закодувати
 * назад. Ключа (секрету) немає — перетворення повністю відоме.
 */
final class WeakCookieCodec {

  private WeakCookieCodec() {}

  static String encode(String value, String salt) {
    String s = value.toLowerCase() + salt;
    s = new StringBuilder(s).reverse().toString();
    s = toHex(s.getBytes(StandardCharsets.UTF_8));
    return Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8));
  }

  static String decode(String cookie, String salt) {
    String hex = new String(Base64.getDecoder().decode(cookie), StandardCharsets.UTF_8);
    String rev = new String(fromHex(hex), StandardCharsets.UTF_8);
    String plain = new StringBuilder(rev).reverse().toString();
    return plain.substring(0, plain.length() - salt.length());
  }

  /** Розкриває сіль із відомого cookie, чий відкритий користувач уже знаний. */
  static String recoverSalt(String cookie, String knownUser) {
    String hex = new String(Base64.getDecoder().decode(cookie), StandardCharsets.UTF_8);
    String rev = new String(fromHex(hex), StandardCharsets.UTF_8);
    String plain = new StringBuilder(rev).reverse().toString(); // = knownUser + salt
    return plain.substring(knownUser.length());
  }

  private static String toHex(byte[] b) {
    StringBuilder sb = new StringBuilder();
    for (byte x : b) sb.append(String.format("%02x", x));
    return sb.toString();
  }

  private static byte[] fromHex(String h) {
    byte[] out = new byte[h.length() / 2];
    for (int i = 0; i < out.length; i++) {
      out[i] = (byte) Integer.parseInt(h.substring(2 * i, 2 * i + 2), 16);
    }
    return out;
  }
}
