/** Dumps linked by shared attacker evidence. */

import { linkIcon } from "./icons.js";
import { state } from "./state.js";
import { esc } from "./utils.js";

// "Brave (Windows, CyberDefenders)" -> "Brave", unless that would make two dumps look the same
export const shortTitle = (id) => {
  const cut = (t) => t.replace(/\s*\(.*\)$/, "") || t;
  const s = cut(title(id));
  return state.data.dumps.filter((d) => cut(title(d.id)) === s).length > 1 ? title(id) : s;
};

const title = (id) => {
  const d = state.data.dumps.find((x) => x.id === id);
  return d ? d.meta.title || id : id;
};

export function linkedTo(id) {
  const c = ((state.data.campaigns || {}).campaigns || []).find((g) => g.includes(id));
  return c ? c.filter((x) => x !== id) : [];
}

export function campaignHtml() {
  const C = state.data.campaigns || { pairs: [], campaigns: [] },
    linked = C.pairs.filter((p) => p.linked);
  const intro = `Dumps are linked when the attacker evidence they share adds up to ${C.threshold || 2.5} or more. Each shared indicator counts by type (process 3, code 3, key 3, IP 2, pattern 1) times its rarity ln((N+1)/df) across the ${state.data.dumps.length} dumps. Programs that come with Windows and addresses owned by Microsoft or a large delivery network do not count.`;
  return `<h2>Campaigns</h2>
    <div class="card campcard"><p class="muted" style="margin:0 0 12px;font-size:13.5px">${intro}</p>
    ${
      linked.length
        ? linked
            .map(
              (p) => `<div class="camp">
              <div class="camphd">${linkIcon}<b>${esc(title(p.a))}</b><span class="muted"> and </span><b>${esc(title(p.b))}</b><span class="campscore">${p.score.toFixed(1)}</span></div>
      <ul>${p.shared.map((x) => `<li><span class="num">${x.weight.toFixed(1)}</span> ${esc(x.label)}</li>`).join("")}</ul>
      </div>`,
            )
            .join("")
        : '<p class="muted">No two dumps share enough attacker evidence to be linked.</p>'
    }
    ${C.pairs.filter((p) => !p.linked).length ? `<p class="muted" style="margin:10px 0 0;font-size:12.5px">${C.pairs.filter((p) => !p.linked).length} other pair(s) share some evidence but stay under the threshold.</p>` : ""}
    </div>`;
}
