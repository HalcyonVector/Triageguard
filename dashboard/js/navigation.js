/** Tab switching. */

import { TABS } from "./constants.js";
import { renderFindings } from "./findings.js";
import { renderHeader } from "./sidebar.js";
import { state } from "./state.js";
import { store } from "./utils.js";

export function show(t) {
  state.tab = TABS[t] ? t : "board";
  document
    .querySelectorAll("main section")
    .forEach((s) => s.classList.toggle("hidden", s.id !== state.tab));
  renderHeader();
  if (state.tab === "findings") renderFindings();
  store.set("tg-tab", state.tab);
  window.scrollTo(0, 0);
}

document
  .querySelectorAll("nav button[data-tab]")
  .forEach((b) => (b.onclick = () => show(b.dataset.tab)));
