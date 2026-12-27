/** DOM, formatting, escaping and storage helpers. */

export const $ = (id) => document.getElementById(id);

export const css = (v) => getComputedStyle(document.documentElement).getPropertyValue(v).trim();

export const esc = (s) =>
  String(s ?? "").replace(
    /[&<>"]/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c],
  );

export const pct = (x) => Math.round(x * 100);

export const store = {
  get(k) {
    try {
      return localStorage.getItem(k);
    } catch {
      return null;
    }
  },
  set(k, v) {
    try {
      localStorage.setItem(k, v);
    } catch {
      // storage can be blocked; the view is then not remembered
    }
  },
};

export const inlineCode = (t) => esc(t).replace(/`([^`]+)`/g, "<code>$1</code>");
