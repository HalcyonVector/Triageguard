/** MITRE ATT&CK view. */

import { TACTICS } from "./constants.js";
import { bindCites } from "./drawer.js";
import { tacticCount, techName } from "./findings-helpers.js";
import { dump, state } from "./state.js";
import { $, esc } from "./utils.js";
import { cite } from "./widgets.js";

export function renderAttack() {
  const d = dump(),
    m = d.matrix,
    other = Object.keys(m).filter((t) => !TACTICS.includes(t));
  const maxT = Math.max(
    1,
    ...state.data.dumps.flatMap((x) => TACTICS.map((t) => tacticCount(x, t))),
  );
  const heat = (n) =>
    n
      ? `background:color-mix(in srgb, var(--exposure) ${Math.round(25 + (65 * n) / maxT)}%, transparent);color:var(--text)`
      : "background:var(--panel2);color:var(--faint)";
  $("attack").innerHTML = `
    <div class="tactics">${[...TACTICS, ...other]
      .map(
        (t) =>
          `<div class="card tactic"><h3>${esc(t)}</h3>${
            Object.keys(m[t] || {}).length
              ? Object.entries(m[t])
                  .map(
                    ([
                      id,
                      refs,
                    ]) => `<div class="tech"><span class="id">${esc(id)}</span><b>${esc(techName(id))}</b>
        <div class="refs">${[...new Set(refs)].map(cite).join(" ")}</div></div>`,
                  )
                  .join("")
              : `<div class="empty">Nothing mapped</div>`
          }</div>`,
      )
      .join("")}</div>
    <h2>All dumps by tactic</h2>
    <div class="card heat">
    <table class="heatwrap">
    <tr>
    <th>
    </th>${TACTICS.map((t) => `<th style="text-align:center">${t}</th>`).join("")}</tr>
      ${state.data.dumps
        .map(
          (x) =>
            `<tr><td class="h">${esc(x.meta.title || x.id)}</td>${TACTICS.map((t) => {
              const n = tacticCount(x, t);
              return `<td class="cell" style="${heat(n)}" title="${esc(
                Object.keys(x.matrix[t] || {})
                  .map((k) => k + " " + techName(k))
                  .join(", ") || "none",
              )}">${n || "·"}</td>`;
            }).join("")}</tr>`,
        )
        .join("")}
    </table></div>
    <p class="note">Mapped from each finding's module, kind and title (triageguard/attack.py). Weak RSA keys are a hygiene problem, not an attacker action, so they get no technique. Prompt-injection findings map to MITRE ATLAS AML.T0051.</p>`;
  bindCites($("attack"));
}
