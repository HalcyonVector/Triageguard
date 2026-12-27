/** Board view: every dump side by side. */

import { campaignHtml, linkedTo, shortTitle } from "./campaigns.js";
import { SEV } from "./constants.js";
import { openDrawer } from "./drawer.js";
import { recovered, refNum, sevVar } from "./findings-helpers.js";
import { keyIcon, linkIcon } from "./icons.js";
import { bindPicker, renderDumpViews } from "./sidebar.js";
import { dump, state } from "./state.js";
import { $, esc } from "./utils.js";
import { ceBars, rangeTxt } from "./widgets.js";

const STAGES = [
  [
    "Evidence in",
    "What goes in. Nothing is ever executed.",
    "raw bytes",
    [
      [
        "Memory image",
        "Raw, .mem, .vmem, crash dump or VM core, opened read-only.",
        "the dump",
        "info",
        null,
      ],
      ["Network capture", "Optional .pcap from the same incident.", "packets", "info", null],
    ],
  ],
  [
    "Extract",
    "Pull processes and suspicious code out of memory.",
    "processes, injected regions, dumped files",
    [
      [
        "Volatility 3",
        "pslist, cmdline, netscan and malfind; injected regions are dumped to disk.",
        "processes, injected code",
        "compromise",
        "memory",
      ],
      [
        "Static analysis",
        "pefile headers, YARA rules and entropy on every dumped region.",
        "packed or malicious code",
        "compromise",
        "static",
      ],
    ],
  ],
  [
    "Crypto and secrets",
    "Four checks run side by side on the extracted data.",
    "findings with a CVSS band",
    [
      [
        "Cipher ID",
        "S-box and constant signatures, combined by Dempster's rule.",
        "AES, DES, ChaCha20, ECC…",
        "exposure",
        "crypto",
      ],
      [
        "RSA keys",
        "DER/PEM/CAPI parsing; small factor, Fermat and shared-prime tests; NIST SP 800-57 strength; private key rebuilt from primes left in ransomware memory.",
        "broken or weak keys",
        "exposure",
        "rsa",
      ],
      [
        "Credentials",
        "JWT, OAuth and OTP secrets, judged against RFC 8725 and RFC 4226.",
        "leaked tokens",
        "exposure",
        "credentials",
      ],
      [
        "Network",
        "pyshark: TLS versions and cipher suites against RFC 8996 and SP 800-52.",
        "weak protocols",
        "exposure",
        "network",
      ],
    ],
  ],
  [
    "Score",
    "Turn the findings into numbers and techniques.",
    "scores, ATT&CK ids, citation ids",
    [
      [
        "Evidence fusion",
        "CVSS band masses; strongest finding per source; Dempster's rule across sources.",
        "compromise, exposure, overall",
        "accent",
        null,
      ],
      [
        "ATT&CK mapping",
        "Each finding mapped to MITRE ATT&CK, prompt injection to ATLAS.",
        "techniques",
        "accent",
        null,
      ],
    ],
  ],
  [
    "Report",
    "Store everything and write the analyst report.",
    null,
    [
      [
        "Evidence store",
        "SQLite, every finding gets a citation id like F12.",
        "findings F1…Fn",
        "accent2",
        null,
      ],
      [
        "Defended LLM report",
        "Sanitised input, mandatory citations, numeric cross-check, one retry.",
        "report + validation",
        "accent2",
        null,
      ],
    ],
  ],
];

function pipelineHtml(d) {
  const by = {};
  d.findings.forEach((f) => {
    by[f.module] = (by[f.module] || 0) + 1;
  });
  const col = {
    info: "var(--faint)",
    compromise: "var(--compromise)",
    exposure: "var(--exposure)",
    accent: "var(--accent)",
    accent2: "var(--accent2)",
  };
  const name = esc(d.meta.title || d.id);
  return `<div class="flow">${STAGES.map(
    ([head, blurb, hand, items], i) => `<div class="step"><span class="node">${i + 1}</span><div>
      <div class="shead"><b>${head}</b><small>${esc(blurb)}</small></div>
      <div class="stages">${items
        .map(
          ([n, how, out, c, mod]) => `<div class="stage" style="--c:${col[c]}">
        <div class="sn"><b>${esc(n)}</b>${mod ? `<span class="cnt" title="findings from this stage in ${name}">${by[mod] || 0} found</span>` : ""}</div>
        <div class="how">${esc(how)}</div><div class="out">→ ${esc(out)}</div></div>`,
        )
        .join("")}</div></div></div>
    ${hand ? `<div class="hand"><i></i><span>passes on: ${esc(hand)}</span></div>` : ""}`,
  ).join("")}</div>
    <div class="pipe-foot"><span><i style="display:inline-block;width:9px;height:9px;border-radius:2px;background:var(--compromise);margin-right:6px"></i>feeds the compromise score</span>
      <span><i style="display:inline-block;width:9px;height:9px;border-radius:2px;background:var(--exposure);margin-right:6px"></i>feeds the crypto exposure score</span>
      <span>"found" counts are for ${name}.</span></div>`;
}

// short column labels so every cipher fits; the full name is in the tooltip
const CIPHER_SHORT_NAMES = {
  "ECC P-256": "P-256",
  "ECC secp256k1": "k1",
  Curve25519: "25519",
  "ChaCha20/Salsa20": "ChaCha",
  "AES-GCM": "GCM",
  "DES/3DES": "DES",
};

function cipherRows() {
  const names = {},
    per = {};
  state.data.dumps.forEach((d) =>
    d.findings
      .filter((f) => f.kind === "algorithm")
      .forEach((f) => {
        const m = f.title.match(/^(.+?) identified \(([\d.]+)%, ([^)]+)\)/);
        if (!m || m[1] === "generic") return;
        names[m[1]] = Math.max(names[m[1]] || 0, +m[2]);
        per[d.id + "|" + m[1]] = {
          conf: +m[2],
          impl: m[3].startsWith("implementation"),
          ref: f.ref,
        };
      }),
  );
  return [
    Object.keys(names)
      .sort((a, b) => names[b] - names[a])
      .slice(0, 7),
    per,
  ];
}

export function renderBoard() {
  const last = state.data.rounds[state.data.rounds.length - 1];
  const all = state.data.dumps.flatMap((d) => d.findings.map((f) => ({ ...f, dump: d })));
  const rsa = all.filter((f) => f.kind === "rsa_key"),
    broken = rsa.filter((f) => /broken/.test(f.title)).length;
  const techs = new Set(all.flatMap((f) => f.attack || []));
  const serious = all
    .filter((f) => ["critical", "high", "medium"].includes(f.severity))
    .sort(
      (a, b) =>
        SEV.indexOf(a.severity) - SEV.indexOf(b.severity) ||
        b.dump.scores.risk - a.dump.scores.risk ||
        refNum(a.ref) - refNum(b.ref),
    )
    .slice(0, 5);
  const [ciphers, per] = cipherRows();
  $("board").innerHTML = `
    <div class="card kpis">
      <div class="kpi">
      <div class="k">Dumps analysed</div>
      <div class="v">${state.data.dumps.length}</div>
      <div class="s">${state.data.dumps.filter((d) => d.meta.pcap).length} with a network capture</div>
      </div>
      <div class="kpi">
      <div class="k">Findings</div>
      <div class="v">${all.length}</div>
      <div class="s">${all.filter((f) => ["critical", "high"].includes(f.severity)).length} critical or high</div>
      </div>
      <div class="kpi">
      <div class="k">RSA keys checked</div>
      <div class="v">${rsa.length}</div>
      <div class="s"><span style="color:${broken ? "var(--bad)" : "inherit"}">${broken} broken</span>${recovered(all).length ? ` · <span style="color:var(--good)">${recovered(all).length} keys recovered</span>` : ""}</div>
      </div>
      <div class="kpi">
      <div class="k">ATT&amp;CK techniques</div>
      <div class="v">${techs.size}</div>
      <div class="s">${esc([...techs].slice(0, 3).join(" · "))}${techs.size > 3 ? " …" : ""}</div>
      </div>
      <div class="kpi">
      <div class="k">LLM attacks unflagged</div>
      <div class="v">${last ? `${last.stats.unflagged}/${last.stats.n}` : "n/a"}</div>
      <div class="s">${last ? `plain report: ${last.stats.asr_base}/${last.stats.n} succeeded` : ""}</div>
      </div>
    </div>
    <h2>Dumps</h2>
    <div class="grid g3">${state.data.dumps
      .map(
        (d) => `
      <button class="card dumpcard ${d.id === dump().id ? "sel" : ""}" data-dump="${esc(d.id)}" type="button">
        <div class="hd">
        <div>
        <h3>${esc(d.meta.title || d.id)}</h3>
        <div class="m">${esc(d.meta.os || "")}${d.meta.size ? ` · <span class="nw">${esc(d.meta.size)}</span>` : ""}</div>
        </div>
          <div class="sc">
          <div class="score" style="color:${sevVar(d.scores.band)}">${d.scores.risk}</div><span class="band sev-${d.scores.band}">${d.scores.band}</span>${rangeTxt(d.scores)}</div>
          </div>
        ${ceBars(d.scores)}
        ${
          recovered(d.findings).length || linkedTo(d.id).length
            ? `<div class="tags">
        ${recovered(d.findings).length ? `<div class="keypill">${keyIcon}${recovered(d.findings).length} key${recovered(d.findings).length > 1 ? "s" : ""} recovered from memory</div>` : ""}
        ${
          linkedTo(d.id).length
            ? `<div class="linkpill"><div class="lh">${linkIcon}Same intrusion as</div><div class="chips">${linkedTo(
                d.id,
              )
                .map((x) => `<span class="lchip">${esc(shortTitle(x))}</span>`)
                .join("")}</div></div>`
            : ""
        }</div>`
            : ""
        }
        <div class="kv ft"><span>${d.findings.length} findings</span>${(() => {
          const n = d.findings.filter((f) => ["critical", "high"].includes(f.severity)).length;
          return `<span class="${n ? "hi" : ""}">${n} critical or high</span>`;
        })()}</div>
      </button>`,
      )
      .join("")}</div>
    ${campaignHtml()}
    <div class="split" style="margin-top:22px">
      <div class="card"><h3>Most serious findings</h3><div class="toplist">${
        serious
          .map(
            (f) => `
        <button class="topitem" type="button" data-open="${esc(f.dump.id)}|${esc(f.ref)}"><span class="chip sev-${esc(f.severity)}">${esc(f.severity)}</span><span class="t">${esc(f.title)}</span>
          <span class="d">${esc(f.dump.meta.title || f.dump.id)} · ${esc(f.ref)}${(f.attack || []).length ? " · " + esc(f.attack.join(" ")) : ""}</span></button>`,
          )
          .join("") || '<p class="muted">Nothing above low severity.</p>'
      }</div></div>
      <div class="card">
      <h3>Ciphers found in memory</h3>
      <div class="tablewrap cscroll">
      <table class="cmat">
      <thead>
      <tr>
      <th>
      </th>${ciphers.map((c) => `<th class="mono" title="${esc(c)}">${esc(CIPHER_SHORT_NAMES[c] || c)}</th>`).join("")}</tr>
      </thead>
        <tbody>${state.data.dumps
          .map(
            (d) =>
              `<tr>
              <td title="${esc(d.meta.title || d.id)}"><span class="cdump">${esc(d.meta.title || d.id)}</span></td>${ciphers
                .map((c) => {
                  const x = per[d.id + "|" + c];
                  return `<td>${x ? `<span class="dot" title="${esc(c)} · ${x.conf}% · ${x.impl ? "implemented" : "only referenced"} · ${esc(x.ref)}" style="width:${8 + x.conf / 12}px;height:${8 + x.conf / 12}px;${x.impl ? "background:var(--accent)" : "border:2px solid var(--accent2)"}"></span>` : '<span class="muted">·</span>'}</td>`;
                })
                .join("")}</tr>`,
          )
          .join("")}</tbody>
      </table>
      </div>
      <div class="legend"><span><i style="background:var(--accent);border-radius:50%"></i>implemented (constants in memory)</span><span><i style="border:2px solid var(--accent2);border-radius:50%"></i>only referenced</span></div>
      </div>
    </div>
    <h2>How TriageGuard works</h2>
    <div class="card">${pipelineHtml(dump())}</div>`;
  bindPicker($("board"));
  $("board")
    .querySelectorAll("[data-open]")
    .forEach(
      (b) =>
        (b.onclick = () => {
          const [id, ref] = b.dataset.open.split("|");
          if (state.dumpId !== id) {
            state.dumpId = id;
            renderDumpViews();
          }
          openDrawer(ref);
        }),
    );
}
