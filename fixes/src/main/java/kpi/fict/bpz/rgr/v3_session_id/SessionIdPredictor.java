package kpi.fict.bpz.rgr.v3_session_id;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Зловмисник: за одним спостереженим ідентифікатором будує множину кандидатів
 * наступного ідентифікатора, припускаючи послідовний префікс (+1) і позначку
 * часу у вікні {@code windowMillis} мілісекунд після спостереженого.
 */
public final class SessionIdPredictor {

  private SessionIdPredictor() {}

  public static Set<String> predictNext(String observed, long windowMillis) {
    Set<String> candidates = new LinkedHashSet<>();
    int dash = observed.lastIndexOf('-');
    if (dash < 0) {
      return candidates; // немає очікуваної структури — передбачити не вдається
    }
    try {
      long prefix = Long.parseLong(observed.substring(0, dash));
      long ts = Long.parseLong(observed.substring(dash + 1));
      for (long t = ts; t <= ts + windowMillis; t++) {
        candidates.add((prefix + 1) + "-" + t);
      }
    } catch (NumberFormatException e) {
      // структура не числова — атака незастосовна
    }
    return candidates;
  }
}
