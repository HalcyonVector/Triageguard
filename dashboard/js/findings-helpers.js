/** Pure helpers for severities, techniques and recovered keys. */

import { state } from "./state.js";

export const refNum = (r) => parseInt(String(r).replace(/\D/g, ""), 10) || 0;

export const sevVar = (s) => `var(--${s === "none" ? "faint" : s})`;

export const massSev = (m) =>
  m >= 0.9 ? "critical" : m >= 0.75 ? "high" : m >= 0.5 ? "medium" : m > 0 ? "low" : "info";

export const techName = (t) => (state.data.techniques[t] || [t])[0];

export function tacticCount(d, t) {
  return new Set(Object.values(d.matrix[t] || {}).flat()).size;
}

export const recovered = (fs) =>
  fs.filter(
    (f) =>
      f.kind === "key_recovered" ||
      (f.kind === "aes_key" && /^AES-/.test(f.title)) ||
      (f.kind === "chacha_key" && /^(ChaCha20|Salsa20) /.test(f.title)),
  );
