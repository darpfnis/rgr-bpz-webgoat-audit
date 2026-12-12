package kpi.fict.bpz.rgr.v5_2fa_bypass;

import java.util.Map;

/** Контракт підтвердження особи за секретними питаннями (урок Authentication Bypass у WebGoat). */
public interface AccountVerifier {

  /** Чи підтверджено особу за наданими відповідями на секретні питання. */
  boolean verifyAccount(Integer userId, Map<String, String> submittedAnswers);
}
