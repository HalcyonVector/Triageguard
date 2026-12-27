/** Small HTML fragments reused by several views. */

import { SEV } from "./constants.js";
import { esc } from "./utils.js";

export const cite = (r) => `<a class="cite" data-ref="${esc(r)}">${esc(r)}</a>`;

export function sevBar(fs) {
  const total = fs.length || 1;
  return `<div class="sevbar">${SEV.map((k) => `<span style="width:${(fs.filter((f) => f.severity === k).length / total) * 100}%;background:var(--${k})"></span>`).join("")}</div>`;
}

export function ceBars(sc) {
  return `<div class="ce">
    <div class="r"><span>compromise</span><span class="track"><i style="width:${sc.compromise}%;background:var(--compromise)"></i></span><b>${sc.compromise}</b></div>
    <div class="r"><span>exposure</span><span class="track"><i style="width:${sc.exposure}%;background:var(--exposure)"></i></span><b>${sc.exposure}</b></div>
    </div>`;
}

export const rangeTxt = (sc) =>
  sc.range
    ? `<div class="rng mono" title="score with every finding at the bottom, then the top of its CVSS band">${sc.range.low.risk} to ${sc.range.high.risk}</div>`
    : "";
