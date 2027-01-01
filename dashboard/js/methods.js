/** Methods view: the scoring table. */

import { state } from "./state.js";
import { $, esc, inlineCode } from "./utils.js";

const METHOD_GROUPS = [
  [
    "Risk scoring",
    [
      "Finding mass",
      "Weak public-only key",
      "Compromise, Crypto exposure 0-100",
      "Overall risk 0-100",
      "Risk band",
      "Score range",
    ],
  ],
  [
    "Cryptography",
    [
      "Entropy region",
      "Cipher confidence",
      "AES from AES-GCM",
      "RSA security bits",
      "RSA broken",
      "RSA strength 0-100",
      "RSA status",
      "AES key found",
      "ChaCha20 / Salsa20 key found",
    ],
  ],
  ["Credentials and network", ["OTP secret", "JWT", "Weak TLS"]],
  [
    "Linking and the LLM report",
    ["Campaign link", "Attack success rate", "Defence effect", "Citation rate", "Cross-check"],
  ],
];

export function renderMethods() {
  const M = state.data.methods || { rows: [] },
    used = new Set();
  const groups = METHOD_GROUPS.map(([name, keys]) => [
    name,
    M.rows.filter((r) => keys.includes(r.score) && used.add(r.score)),
  ]);
  const rest = M.rows.filter((r) => !used.has(r.score));
  if (rest.length) groups.push(["Other", rest]);
  $("methods").innerHTML = `
    <div class="card">
    <p style="margin:0">Every score is computed in code, never by the LLM. Each rule below names its formula, the published standard or paper it rests on, and the part that is our own choice because no standard covers it.</p>
      <div class="formula" style="margin-top:12px">overall risk = 1 − (1 − C)(1 − 0.5·E), where C = compromise, E = crypto exposure and each is fused by Dempster's rule</div>
      </div>
    ${groups
      .filter((g) => g[1].length)
      .map(
        ([name, rows]) => `<h2>${esc(name)}</h2>
      <div class="card tablewrap">
      <table class="mtable">
      <colgroup><col style="width:15%"><col style="width:38%"><col style="width:31%"><col style="width:16%"></colgroup>
      <tr>
      <th>Score</th>
      <th>Formula</th>
      <th>Based on</th>
      <th>Our own choice</th>
      </tr>${rows
        .map(
          (r) => `<tr>
        <td style="font-weight:600">${esc(r.score)}</td>
        <td style="font-size:13px">${inlineCode(r.formula)}</td>
        <td class="muted" style="font-size:13px">${inlineCode(r.basis)}</td>
        <td class="muted" style="font-size:13px">${inlineCode(r.choice)}</td>
        </tr>`,
        )
        .join("")}</table></div>`,
      )
      .join("")}
    ${M.note ? `<p class="note">${inlineCode(M.note)}</p>` : ""}
    <p class="note">Full text, with what changed and why: docs/FORMULAS.md in the repository.</p>`;
}
