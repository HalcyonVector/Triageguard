/** Findings table and its filters. */

import { SEV } from "./constants.js";
import { bindCites } from "./drawer.js";
import { refNum } from "./findings-helpers.js";
import { dump, state } from "./state.js";
import { $, esc } from "./utils.js";
import { cite } from "./widgets.js";

export function renderFindings() {
  const all = dump().findings;
  const mods = [...new Set(all.map((f) => f.module))].sort();
  const q = state.query.toLowerCase();
  const rows = all
    .filter(
      (f) =>
        (state.severity === "all" || f.severity === state.severity) &&
        (state.module === "all" || f.module === state.module) &&
        (!q ||
          (f.title + f.kind + f.ref + f.location + (f.attack || []).join(" "))
            .toLowerCase()
            .includes(q)),
    )
    .sort((a, b) => refNum(a.ref) - refNum(b.ref));
  $("findings").innerHTML = `
    <div class="filters">
      ${["all", ...SEV].map((k) => `<button type="button" data-sev="${k}" class="${state.severity === k ? "on" : ""}">${k}</button>`).join("")}
      <select id="mod" aria-label="Module"><option value="all">all modules</option>${mods.map((m) => `<option ${state.module === m ? "selected" : ""}>${esc(m)}</option>`).join("")}</select>
      <input id="q" placeholder="Search findings or T-ids" value="${esc(state.query)}" aria-label="Search findings">
      <span class="muted mono" style="font-size:12px">${rows.length} of ${all.length}</span>
    </div>
    <div class="card tablewrap"><table>
      <tr><th>Ref</th><th>Severity</th><th>Module</th><th>Finding</th><th>ATT&amp;CK</th></tr>
      ${rows
        .map(
          (f) => `<tr id="row-${esc(f.ref)}" class="${state.highlight === f.ref ? "hit" : ""}">
        <td class="ref">${cite(f.ref)}</td><td><span class="chip sev-${esc(f.severity)}">${esc(f.severity)}</span></td>
        <td class="mono" style="font-size:12px">${esc(f.module)}/${esc(f.kind)}</td>
        <td class="title">${esc(f.title)}</td>
        <td>${(f.attack || []).map((t) => `<span class="tq">${esc(t)}</span>`).join("")}</td></tr>`,
        )
        .join("")}
    </table></div>`;
  $("findings")
    .querySelectorAll("[data-sev]")
    .forEach(
      (b) =>
        (b.onclick = () => {
          state.severity = b.dataset.sev;
          renderFindings();
        }),
    );
  $("mod").onchange = (e) => {
    state.module = e.target.value;
    renderFindings();
  };
  $("q").oninput = (e) => {
    state.query = e.target.value;
    const pos = e.target.selectionStart;
    renderFindings();
    const i = $("q");
    i.focus();
    i.setSelectionRange(pos, pos);
  };
  bindCites($("findings"));
}
