/** Summary view: how the risk score was fused. */

import { SEV } from "./constants.js";
import { bindCites } from "./drawer.js";
import { massSev, recovered, refNum, sevVar, techName } from "./findings-helpers.js";
import { keyIcon } from "./icons.js";
import { dump } from "./state.js";
import { $, css, esc, pct } from "./utils.js";
import { ceBars, cite, sevBar } from "./widgets.js";

function fusionSvg(d) {
  const sc = d.scores,
    rows = d.breakdown;
  const pick = (h) => rows.filter((r) => r.hypothesis === h).slice(0, 4);
  const left = [...pick("compromise"), ...pick("exposure")];
  const H = 34,
    G = 10,
    W = 640;
  const n = Math.max(left.length, 2),
    height = Math.max(n * (H + G) + 20, 200);
  const cy = { compromise: height * 0.3, exposure: height * 0.72 };
  const col = { compromise: css("--compromise"), exposure: css("--exposure") },
    faint = css("--faint"),
    text = css("--text"),
    muted = css("--muted"),
    panel = css("--bg2"),
    line = css("--line");
  let s = `<svg viewBox="0 0 ${W} ${height}" role="img" aria-label="Evidence fusion from sources to the overall risk">`;
  left.forEach((r, i) => {
    const y = 10 + i * (H + G),
      c = css("--" + massSev(r.mass)),
      yc = y + H / 2,
      ty = cy[r.hypothesis];
    s += `<path d="M210 ${yc} C 260 ${yc}, 260 ${ty}, 300 ${ty}" stroke="${c}" stroke-opacity=".85" stroke-width="${1 + r.mass * 3}" fill="none"/>`;
    s += `<rect x="0" y="${y}" width="210" height="${H}" rx="7" fill="${panel}" stroke="${c}"/>`;
    s += `<text x="10" y="${y + 15}" font-size="11" fill="${text}">${esc(r.source.length > 24 ? r.source.slice(0, 23) + "…" : r.source)}</text>`;
    s += `<text x="10" y="${y + 28}" font-size="10" fill="${muted}">${r.count} finding${r.count > 1 ? "s" : ""} · top ${esc(r.ref)}</text>`;
    s += `<text x="200" y="${y + 21}" font-size="12" font-weight="700" fill="${c}" text-anchor="end">${r.mass.toFixed(2)}</text>`;
  });
  if (!left.length)
    s += `<text x="0" y="40" font-size="12" fill="${faint}">No finding above info severity.</text>`;
  ["compromise", "exposure"].forEach((h) => {
    const y = cy[h],
      v = sc[h];
    s += `<path d="M440 ${y} C 480 ${y}, 480 ${height / 2}, 515 ${height / 2}" stroke="${col[h]}" stroke-width="${h === "exposure" ? 2 : 3}" ${h === "exposure" ? 'stroke-dasharray="5 4"' : ""} fill="none"/>`;
    s += `<rect x="300" y="${y - 26}" width="140" height="52" rx="9" fill="${panel}" stroke="${col[h]}"/>`;
    s += `<text x="312" y="${y - 7}" font-size="10" fill="${muted}" letter-spacing="1">${h === "exposure" ? "EXPOSURE ×" + sc.reliability : "COMPROMISE"}</text>`;
    s += `<text x="312" y="${y + 16}" font-size="20" font-weight="700" fill="${text}">${v}</text>`;
  });
  const oc = css("--" + (sc.band === "none" ? "faint" : sc.band));
  s += `<rect x="515" y="${height / 2 - 38}" width="122" height="76" rx="11" fill="${panel}" stroke="${oc}" stroke-width="2"/>`;
  s += `<text x="528" y="${height / 2 - 16}" font-size="10" fill="${muted}" letter-spacing="1">OVERALL</text>`;
  s += `<text x="528" y="${height / 2 + 20}" font-size="32" font-weight="700" fill="${oc}">${sc.risk}</text>`;
  s += `<line x1="0" y1="${height - 1}" x2="${W}" y2="${height - 1}" stroke="${line}"/>`;
  return s + "</svg>";
}

const riskBandName = (s) =>
  s >= 90 ? "critical" : s >= 70 ? "high" : s >= 40 ? "medium" : s > 0 ? "low" : "none";

function rangeBar(sc) {
  const lo = sc.range.low.risk,
    hi = sc.range.high.risk;
  const ticks = [40, 70, 90].map((x) => `<i class="tick" style="left:${x}%"></i>`).join("");
  return `<div class="rbar">${ticks}<span class="rspan" style="left:${lo}%;width:${Math.max(hi - lo, 1)}%"></span><span class="rdot" style="left:${sc.risk}%;background:${sevVar(sc.band)}"></span></div>
    <div class="rlab mono"><span>0</span><span style="left:40%">40</span><span style="left:70%">70</span><span style="left:90%">90</span><span style="right:0;left:auto;transform:none">100</span></div>`;
}

export function renderSummary() {
  const d = dump(),
    sc = d.scores,
    fs = d.findings,
    chk = d.llm_check;
  const hits = fs
    .filter((f) => ["critical", "high", "medium"].includes(f.severity))
    .sort(
      (a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity) || refNum(a.ref) - refNum(b.ref),
    );
  const counts = {};
  SEV.forEach((k) => (counts[k] = fs.filter((f) => f.severity === k).length));
  const why =
    sc.compromise >= 90 && sc.exposure >= 90
      ? "Strong signs of compromise and broken cryptography. Act on both."
      : sc.compromise >= sc.exposure
        ? sc.compromise >= 70
          ? "Strong signs an attacker acted on this host."
          : "Some suspicious activity; worth a closer look."
        : "The cryptography in memory is weak, even if there is little sign of an attacker.";
  $("summary").innerHTML = `
    <div class="split">
      <div class="card fusion"><h3>How the risk score was built</h3>${fusionSvg(d)}
        <div class="formula">overall = 1 − (1 − C)(1 − ${sc.reliability}·E) · each source counts once (its strongest finding), sources combine by Dempster's rule</div>
        </div>
      <div class="card"><h3>Verdict</h3>
        <div class="verdict">
        <div class="big" style="color:${sevVar(sc.band)}">${sc.risk}</div>
        <div><span class="band sev-${sc.band}">${sc.band}</span><div class="why">${why}</div>
        </div>
        </div>
        ${
          sc.range
            ? `<div class="rangebar">${rangeBar(sc)}<div class="muted" style="font-size:12.5px;margin-top:6px">Range ${sc.range.low.risk} to ${sc.range.high.risk}: every finding taken at the bottom, then the top of its CVSS band (interval masses, Denoeux 1999). ${riskBandName(sc.range.low.risk) === riskBandName(sc.range.high.risk) ? "The band holds either way." : `The band could be ${riskBandName(sc.range.low.risk)} or ${riskBandName(sc.range.high.risk)}.`}</div>
        </div>`
            : ""
        }
        <div style="margin-top:16px">${ceBars(sc)}</div>
        <div style="margin-top:16px">${sevBar(fs)}<div class="legend">${SEV.map((k) => `<span><i style="background:var(--${k})"></i>${k} ${counts[k]}</span>`).join("")}</div>
        </div>
      </div>
    </div>
    <div class="grid g4" style="margin-top:14px">
      <div class="card stat">
      <div class="label">Findings</div>
      <div class="num">${fs.length}</div>
      <div class="sub">${esc(d.meta.size || "")} ${d.meta.pcap ? "· " + esc(d.meta.pcap) : ""}</div>
      </div>
      <div class="card stat">
      <div class="label">ATT&amp;CK techniques</div>
      <div class="num">${new Set(fs.flatMap((f) => f.attack || [])).size}</div>
      <div class="sub">${[...new Set(fs.flatMap((f) => f.attack || []))].join(" · ") || "none mapped"}</div>
      </div>
      <div class="card stat"><div class="label">LLM report</div>${
        chk
          ? `<div class="num">${pct(chk.citation_rate)}%</div>
          <div class="lab">of claims cite a finding <span class="tag ${chk.flagged ? "flag" : "ok"}">${chk.flagged ? "flagged" : "passed"}</span></div>`
          : `<div class="num" style="color:var(--faint)">n/a</div><div class="lab">no LLM report saved yet</div>`
      }</div>
      <div class="card stat">
      <div class="label">Source</div>
      <div class="lab" style="margin-top:4px;color:var(--text)">${esc(d.meta.source || "unknown")}</div>
      </div>
    </div>
    ${
      recovered(fs).length
        ? `<div class="card keycall"><h3>${keyIcon}Keys recovered from memory</h3>
      <p>Data encrypted under these keys can be decrypted without the attacker's help. RSA keys come from primes (or a whole private key blob) that Windows 7's CryptoAPI leaves in the process that generated them, the flaw wannakey and WanaKiwi used against WannaCry in 2017. AES keys come from their expanded key schedules, found the way Halderman et al. (2008) found disk keys in RAM; only a fingerprint of each AES key is kept.</p>
      <ul>${recovered(fs)
        .map((f) => `<li>${cite(f.ref)} ${esc(f.title.replace(/: data encrypted.*$/, ""))}</li>`)
        .join("")}</ul></div>`
        : ""
    }
    <h2>What to act on</h2>
    <div class="card tablewrap"><table>
      <tr><th>Ref</th><th>Severity</th><th>Finding</th><th>ATT&amp;CK</th></tr>
      ${
        hits
          .map(
            (f) => `<tr>
            <td class="ref">${cite(f.ref)}</td>
            <td><span class="chip sev-${esc(f.severity)}">${esc(f.severity)}</span></td>
            <td class="title">${esc(f.title)}</td>
        <td>${(f.attack || []).map((t) => `<span class="tq" title="${esc(techName(t))}">${esc(t)}</span>`).join("") || '<span class="muted">·</span>'}</td>
        </tr>`,
          )
          .join("") || `<tr><td colspan="4" class="muted">Nothing above low severity.</td></tr>`
      }
    </table></div>`;
  bindCites($("summary"));
}
