/** Finding details drawer. */

import { techName } from "./findings-helpers.js";
import { show } from "./navigation.js";
import { dump, state } from "./state.js";
import { $, esc } from "./utils.js";

export function bindCites(root) {
  root.querySelectorAll("a.cite").forEach(
    (a) =>
      (a.onclick = (e) => {
        e.preventDefault();
        openDrawer(a.dataset.ref);
      }),
  );
}

export function openDrawer(ref) {
  const d = dump(),
    f = d.findings.find((x) => x.ref === ref);
  const dr = $("drawer");
  if (!f) {
    dr.innerHTML = `<button class="x" type="button" id="dx">Close</button><p class="muted">${esc(ref)} is not a finding in ${esc(d.meta.title || d.id)}.</p>`;
  } else {
    const src = `${f.module}/${f.kind}`,
      row = d.breakdown.find((r) => r.source === src);
    dr.innerHTML = `<button class="x" type="button" id="dx">Close</button>
      <div><span class="tq" style="font-size:13px">${esc(f.ref)}</span> <span class="chip sev-${esc(f.severity)}">${esc(f.severity)}</span></div>
      <div class="big">${esc(f.title)}</div>
      <dl>
        <dt>Source</dt><dd class="mono" style="font-size:12.5px">${esc(src)}</dd>
        <dt>Location</dt><dd class="mono" style="font-size:12.5px">${esc(f.location || "none")}</dd>
        <dt>Image</dt><dd class="mono" style="font-size:12.5px">${esc(f.source || "none")}</dd>
        <dt>Counts as</dt>
        <dd>${row ? `${esc(row.hypothesis)}, mass ${row.mass.toFixed(2)}${row.ref === f.ref ? " (strongest in its source)" : ` (source led by ${esc(row.ref)})`}` : "context only, adds nothing to the risk"}</dd>
        <dt>ATT&amp;CK</dt>
        <dd>${(f.attack || []).map((t) => `<div><span class="tq">${esc(t)}</span> ${esc(techName(t))}</div>`).join("") || "none"}</dd>
      </dl>
      <button class="linkbtn" type="button" id="dgo">Show in the findings table</button>`;
    $("dgo").onclick = () => {
      state.highlight = f.ref;
      state.severity = "all";
      state.module = "all";
      state.query = "";
      closeDrawer();
      show("findings");
      const r = $("row-" + f.ref);
      if (r) r.scrollIntoView({ block: "center", behavior: "smooth" });
    };
  }
  $("dx").onclick = closeDrawer;
  dr.classList.add("open");
  $("dx").focus();
}

export function closeDrawer() {
  $("drawer").classList.remove("open");
}

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") closeDrawer();
});
