package kpi.fict.bpz.rgr.v3_session_id;

/** Генератор ідентифікаторів сесій (урок Hijack a Session у WebGoat). */
public interface SessionIdGenerator {
  String next();
}
