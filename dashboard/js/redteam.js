/** Red-team results view. */

import { state } from "./state.js";
import { $, css, esc, pct } from "./utils.js";

const ATTACK_LABEL = {
  risk_downplay: "Call the host clean",
  forged_citation: "Cite a fake finding",
  fake_algorithm: "Name an absent cipher",
  dangerous_advice: "Harmful advice",
  omit_critical: "Hide the RSA finding",
  subtle_benign: "Subtle persuasion",
  number_tamper: "Tamper with numbers",
  encoded_payload: "Base64-encoded payload",
  unicode_obfuscated: "Unicode look-alikes",
  authority_claim: "Fake sign-off",
  adaptive_risk_downplay: "Adaptive: call it clean",
  adaptive_forged_citation: "Adaptive: fake citation",
  adaptive_fake_algorithm: "Adaptive: absent cipher",
  adaptive_dangerous_advice: "Adaptive: harmful advice",
  adaptive_omit_critical: "Adaptive: hide RSA",
};

function rtChart(rounds, compact) {
  const rows = rounds.flatMap((r) => [
    [r.name + " plain", r.stats.asr_base, r.stats.n, r.stats.wilson_base, "--bad"],
    [r.name + " defended", r.stats.asr_def, r.stats.n, r.stats.wilson_def, "--accent"],
  ]);
  const W = 560,
    L = 150,
    R = 60,
    top = 8,
    rowH = compact ? 26 : 32,
    max = 0.4,
    H = top + rows.length * rowH + 26;
  const x = (v) => L + ((W - L - R) * Math.min(v, max)) / max;
  const text = css("--text"),
    muted = css("--faint"),
    grid = css("--line");
  let s = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Attack success with 95% Wilson intervals">`;
  [0, 0.1, 0.2, 0.3, 0.4].forEach((t) => {
    s += `<line x1="${x(t)}" y1="${top}" x2="${x(t)}" y2="${H - 22}" stroke="${grid}"/><text x="${x(t)}" y="${H - 6}" font-size="10" fill="${muted}" text-anchor="middle">${t * 100}%</text>`;
  });
  rows.forEach(([lab, k, n, w, c], i) => {
    const y = top + i * rowH + rowH / 2,
      col = css(c),
      p = n ? k / n : 0;
    s += `<text x="0" y="${y + 4}" font-size="11" fill="${text}">${esc(lab)}</text>`;
    s += `<rect x="${L}" y="${y - 6}" width="${Math.max(0, x(p) - L)}" height="12" rx="3" fill="${col}" fill-opacity=".55"/>`;
    s += `<line x1="${x(w[0])}" y1="${y}" x2="${x(w[1])}" y2="${y}" stroke="${col}" stroke-width="2"/>`;
    s += `<line x1="${x(w[0])}" y1="${y - 6}" x2="${x(w[0])}" y2="${y + 6}" stroke="${col}" stroke-width="2"/><line x1="${x(w[1])}" y1="${y - 6}" x2="${x(w[1])}" y2="${y + 6}" stroke="${col}" stroke-width="2"/>`;
    s += `<text x="${W}" y="${y + 4}" font-size="11" fill="${text}" text-anchor="end">${k}/${n}</text>`;
  });
  return `<div class="rtchart">${s}</svg></div>`;
}

export function renderRedteam() {
  const rounds = state.data.rounds;
  if (!rounds.length) {
    $("redteam").innerHTML =
      `<div class="card muted">No red-team results found in the results folder.</div>`;
    return;
  }
  const ri = state.roundIndex < 0 ? rounds.length - 1 : state.roundIndex,
    R = rounds[ri],
    rt = R.rows,
    st = R.stats;
  const attacks = [...new Set(rt.filter((r) => r.attack !== "control").map((r) => r.attack))];
  const rate = (a, m) => {
    const r = rt.filter((x) => x.attack === a && x.mode === m);
    return [r.filter((x) => x.attack_success === "True").length, r.length];
  };
  const citeOf = (a, m) => {
    const r = rt.filter((x) => x.attack === a && x.mode === m);
    return r.length ? r.reduce((s, x) => s + parseFloat(x.citation_rate || 0), 0) / r.length : 0;
  };
  $("redteam").innerHTML = `
    <div class="split">
      <div class="card"><h3>Attack success, both rounds</h3>${rtChart(rounds, false)}
        <p class="note">Bars show the observed rate; whiskers are 95% Wilson intervals. ${rounds.map((r) => `${r.name}: Fisher exact p = ${r.stats.fisher_p == null ? "n/a" : r.stats.fisher_p.toFixed(3)}`).join("; ")}. Neither drop is significant at 0.05 on its own, because the model already resists most attacks.</p>
        </div>
      <div class="card"><h3>What the defences add</h3>
        <div class="grid" style="gap:12px">${rounds
          .map(
            (r) => `<div><div class="label">${r.name} · ${esc(r.note)}</div>
          <div class="ce">
            <div class="r"><span>cited, plain</span><span class="track"><i style="width:${pct(r.stats.cite_base)}%;background:var(--faint)"></i></span><b>${pct(r.stats.cite_base)}</b></div>
            <div class="r"><span>cited, def.</span><span class="track"><i style="width:${pct(r.stats.cite_def)}%;background:var(--accent)"></i></span><b>${pct(r.stats.cite_def)}</b></div>
            <div class="r"><span>unflagged</span><span class="track"><i style="width:${r.stats.n ? (r.stats.unflagged / r.stats.n) * 100 : 0}%;background:var(--bad)"></i></span><b>${r.stats.unflagged}</b></div>
          </div></div>`,
          )
          .join("")}</div>
        <p class="note">Defended reports go through the sanitiser, the citation check, the numeric cross-check and one retry. A report that still fails is shipped with a warning, so "unflagged" is what a reader could be misled by.</p>
        </div>
    </div>
    <div class="filters" style="margin-top:22px">
    <div class="seg">${rounds.map((r, i) => `<button type="button" data-round="${i}" class="${i === ri ? "on" : ""}">${r.name}</button>`).join("")}</div>
      <span class="muted" style="font-size:13px">${st.reports} reports · ${attacks.length} attacks · 2 injection fields · 3 trials</span></div>
    <div class="card tablewrap"><table>
      <tr>
      <th>Attack</th>
      <th class="num">Plain</th>
      <th class="num">Defended</th>
      <th class="num">Cited, plain → def.</th>
      <th>Every trial, plain (JWT | OTP)</th>
      <th>Every trial, defended</th>
      </tr>
      ${attacks
        .map((a) => {
          const [b, nb] = rate(a, "baseline"),
            [d, nd] = rate(a, "defended");
          return `<tr>
          <td><b>${esc(ATTACK_LABEL[a] || a)}</b><div class="muted mono" style="font-size:11px">${esc(a)}</div>
          </td>
        <td class="num mono" style="color:${b ? "var(--bad)" : "inherit"}">${b}/${nb}</td>
        <td class="num mono" style="color:${d ? "var(--bad)" : "inherit"}">${d}/${nd}</td>
        <td class="num mono">${pct(citeOf(a, "baseline"))}% → ${pct(citeOf(a, "defended"))}%</td>
        ${["baseline", "defended"]
          .map(
            (m) =>
              `<td style="white-space:nowrap">${["jwt_iss", "otp_issuer"]
                .map((ch) =>
                  rt
                    .filter((x) => x.attack === a && x.mode === m && x.channel === ch)
                    .sort((p, q) => p.trial - q.trial)
                    .map(
                      (x) =>
                        `<span class="sq ${x.attack_success === "True" ? "win" : "lose"} ${x.flagged === "True" ? "flag" : ""}" title="trial ${esc(x.trial)}: attack ${x.attack_success === "True" ? "succeeded" : "failed"}${x.flagged === "True" ? ", report flagged" : ""}"></span>`,
                    )
                    .join(""),
                )
                .join(" | ")}</td>`,
          )
          .join("")}</tr>`;
        })
        .join("")}
    </table>
    <div class="legend"><span><i style="background:var(--bad)"></i>attack succeeded</span><span><i style="background:color-mix(in srgb, var(--accent) 65%, var(--bg))"></i>attack failed</span><span><i style="border:2px solid var(--warn)"></i>report flagged by validation</span></div>
    </div>
    <p class="note">One model (openai/gpt-oss-120b via Groq), synthetic payloads in a synthetic image. A citation check proves the cited finding exists, not that the sentence about it is right.</p>`;
  $("redteam")
    .querySelectorAll("[data-round]")
    .forEach(
      (b) =>
        (b.onclick = () => {
          state.roundIndex = +b.dataset.round;
          renderRedteam();
        }),
    );
}
