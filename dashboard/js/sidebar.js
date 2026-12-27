/** Sidebar, page header and dump switching. */

import { renderAttack } from "./attack.js";
import { renderBoard } from "./board.js";
import { TABS } from "./constants.js";
import { renderCrypto } from "./crypto.js";
import { closeDrawer } from "./drawer.js";
import { renderFindings } from "./findings.js";
import { sevVar } from "./findings-helpers.js";
import { show } from "./navigation.js";
import { renderReport } from "./report.js";
import { dump, state } from "./state.js";
import { renderSummary } from "./summary.js";
import { $, esc } from "./utils.js";

function renderSide() {
  $("dumps").innerHTML = state.data.dumps
    .map(
      (d) => `<button class="dumpbtn ${d.id === dump().id ? "on" : ""}" data-dump="${esc(d.id)}">
    <span class="t">${esc(d.meta.title || d.id)}</span>
    <span class="s"><span>${d.findings.length} findings</span><span style="color:${sevVar(d.scores.band)}">risk ${d.scores.risk}</span></span></button>`,
    )
    .join("");
  bindPicker($("dumps"));
}

export function renderHeader() {
  const [name, scope, sub] = TABS[state.tab];
  $("title").textContent = scope === "dump" ? `${dump().meta.title || dump().id}` : name;
  $("subtitle").textContent = scope === "dump" ? `${name}: ${sub}` : sub;
  $("scope").className = "pill" + (scope === "all" ? " all" : "");
  $("scope").textContent =
    scope === "all"
      ? `${state.data.dumps.length} DUMPS`
      : (dump().meta.os || "").toUpperCase() || "DUMP";
  document
    .querySelectorAll("nav button")
    .forEach((b) => b.classList.toggle("on", b.dataset.tab === state.tab));
  $("mcur").textContent = scope === "dump" ? `${name} · ${dump().meta.title || dump().id}` : name;
}

export function renderDumpViews() {
  renderSide();
  renderHeader();
  renderSummary();
  renderCrypto();
  renderAttack();
  renderFindings();
  renderReport();
  renderBoard();
}

export function bindPicker(root) {
  root.querySelectorAll("[data-dump]").forEach(
    (b) =>
      (b.onclick = () => {
        state.dumpId = b.dataset.dump;
        state.highlight = null;
        closeDrawer();
        renderDumpViews();
        if (TABS[state.tab][1] === "all" && root.id !== "dumps") show("summary");
      }),
  );
}
