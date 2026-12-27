/** Report view and its small markdown renderer. */

import { bindCites } from "./drawer.js";
import { dump, state } from "./state.js";
import { $, esc, pct } from "./utils.js";

function inline(s) {
  return esc(s)
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>")
    .replace(/(^|[^*])\*([^*\s][^*]*)\*/g, "$1<i>$2</i>")
    .replace(/[[【]F(\d+)[\]】]/g, (m, n) => `<a class="cite" data-ref="F${n}">[F${n}]</a>`);
}

function markdown(src) {
  src = (src || "").replace(/[\u200b\u2060]/g, "");
  const lines = src.split(/\r?\n/),
    out = [];
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim();
    if (!t) continue;
    if (/^-{3,}$/.test(t)) {
      out.push("<hr>");
      continue;
    }
    const h = t.match(/^(#{1,4})\s+(.*)$/);
    if (h) {
      out.push(`<h${h[1].length + 1}>${inline(h[2])}</h${h[1].length + 1}>`);
      continue;
    }
    if (t.startsWith("|")) {
      const rows = [];
      while (i < lines.length && lines[i].trim().startsWith("|")) {
        rows.push(lines[i].trim());
        i++;
      }
      i--;
      const cells = (r) =>
        r
          .replace(/^\||\|$/g, "")
          .split("|")
          .map((c) => c.trim());
      const body = rows.filter((r) => !/^\|[\s:|-]+\|?$/.test(r));
      out.push(
        "<table>" +
          body
            .map(
              (r, k) =>
                "<tr>" +
                cells(r)
                  .map((c) => (k === 0 ? `<th>${inline(c)}</th>` : `<td>${inline(c)}</td>`))
                  .join("") +
                "</tr>",
            )
            .join("") +
          "</table>",
      );
      continue;
    }
    if (/^[-*]\s+/.test(t)) {
      const items = [];
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*[-*]\s+/, ""));
        i++;
      }
      i--;
      out.push("<ul>" + items.map((x) => `<li>${inline(x)}</li>`).join("") + "</ul>");
      continue;
    }
    out.push(`<p>${inline(t)}</p>`);
  }
  return out.join("\n");
}

export function renderReport() {
  const d = dump(),
    kind = state.reportKind === "llm" && !d.report_llm ? "rules" : state.reportKind,
    chk = d.llm_check;
  const text = kind === "llm" ? d.report_llm : d.report_rules;
  $("report").innerHTML = `
    <div class="filters">
      <div class="seg"><button type="button" data-kind="llm" class="${kind === "llm" ? "on" : ""}" ${d.report_llm ? "" : "disabled title='No LLM report saved for this dump yet'"}>LLM report (defended)</button>
      <button type="button" data-kind="rules" class="${kind === "rules" ? "on" : ""}">Rule-based report</button></div>
      <span class="muted" style="font-size:13px">Click a citation like [F12] to see the finding.</span>
    </div>
    ${
      kind === "llm" && chk
        ? `<div class="card" style="margin-bottom:14px"><div class="strip">
      <div><div class="k">Claims cited</div><div class="v">${pct(chk.citation_rate)}%</div></div>
      <div><div class="k">Findings cited</div><div class="v">${chk.cited_refs}</div></div>
      <div><div class="k">Risk stated / rule</div><div class="v">${chk.llm_risk ?? "n/a"} / ${chk.rule_risk}</div></div>
      <div><div class="k">Invalid citations</div><div class="v">${chk.invalid_refs.length}</div></div>
      <div>
      <div class="k">Validation</div>
      <div class="v"><span class="tag ${chk.flagged ? "flag" : "ok"}">${chk.flagged ? "flagged" : "passed"}</span></div>
      </div>
      </div>
      </div>`
        : ""
    }
    <div class="card report">${text ? markdown(text) : "<p class='muted'>No report found in the results folder.</p>"}</div>`;
  $("report")
    .querySelectorAll("[data-kind]")
    .forEach(
      (b) =>
        (b.onclick = () => {
          state.reportKind = b.dataset.kind;
          renderReport();
        }),
    );
  bindCites($("report"));
}
