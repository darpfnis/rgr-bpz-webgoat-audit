package kpi.fict.bpz.rgr.v3_session_id;

import java.util.function.LongSupplier;

/**
 * ВРАЗЛИВА реалізація (CWE-330: використання недостатньо випадкових значень;
 * CWE-340: передбачуваність ідентифікатора).
 *
 * Відтворює дефект уроку HijackSessionAuthenticationProvider: ідентифікатор
 * сесії формується як послідовний лічильник, доповнений позначкою часу
 * ({@code ++id + "-" + epochMilli}). Спостерігши один ідентифікатор, зловмисник
 * вгадує наступний, збільшивши числовий префікс на 1 і підібравши позначку часу
 * у невеликому вікні.
 */
public class VulnerableSessionIdGenerator implements SessionIdGenerator {

  private long id; // початкове значення (у WebGoat — Random().nextLong())
  private final LongSupplier clock;

  public VulnerableSessionIdGenerator(long seed, LongSupplier clockMillis) {
    this.id = seed;
    this.clock = clockMillis;
  }

  @Override
  public String next() {
    return (++id) + "-" + clock.getAsLong();
  }
}
