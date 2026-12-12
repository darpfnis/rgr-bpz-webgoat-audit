package kpi.fict.bpz.rgr.v3_session_id;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * Вразливість 3 — передбачуваний ідентифікатор сесії. CWE-330 / CWE-384.
 *
 * Сценарій атаки: зловмисник спостерігає власний ідентифікатор сесії та
 * передбачає наступний (виданий жертві) ідентифікатор.
 */
class V3SessionIdTest {

  /** Керований «годинник», що повертає задане значення мілісекунд. */
  private static LongSupplier clockAt(AtomicLong holder) {
    return holder::get;
  }

  @Test
  @DisplayName("На ВРАЗЛИВОМУ коді: наступний ідентифікатор потрапляє в множину передбачених")
  void exploit_onVulnerable_succeeds() {
    AtomicLong now = new AtomicLong(1_000_000L);
    VulnerableSessionIdGenerator gen = new VulnerableSessionIdGenerator(500L, clockAt(now));

    String observed = gen.next(); // ідентифікатор зловмисника
    now.addAndGet(37); // минув час до видачі наступної сесії
    String victimNext = gen.next(); // ідентифікатор жертви

    var predicted = SessionIdPredictor.predictNext(observed, 1000);
    assertTrue(
        predicted.contains(victimNext),
        "ВРАЗЛИВІСТЬ: ідентифікатор жертви " + victimNext + " передбачено зі спостереженого");
  }

  @Test
  @DisplayName("Регресія: на ВИПРАВЛЕНОМУ коді наступний ідентифікатор не передбачається")
  void regression_onFixed_attackBlocked() {
    FixedSessionIdGenerator gen = new FixedSessionIdGenerator();

    String observed = gen.next();
    String victimNext = gen.next();

    // Жодної послідовної чи часової структури — предиктор не дає кандидатів,
    // а отже не містить реального наступного ідентифікатора.
    var predicted = SessionIdPredictor.predictNext(observed, 1000);
    assertFalse(predicted.contains(victimNext), "ідентифікатор не має передбачатися");

    // Додатково: 128 біт у base64url — довжина 22 символи, без роздільника '-'.
    assertFalse(victimNext.contains("-"), "ідентифікатор не має послідовної структури");
    assertTrue(victimNext.length() >= 22, "ідентифікатор має містити ≥128 біт ентропії");
  }
}
