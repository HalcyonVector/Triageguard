/** Cryptography view. */

import { bindCites } from "./drawer.js";
import { dump } from "./state.js";
import { $, esc } from "./utils.js";
import { cite } from "./widgets.js";

export function renderCrypto() {
  const fs = dump().findings;
  const algos = fs
    .filter((f) => f.kind === "algorithm")
    .map((f) => {
      const m = f.title.match(/^(.+?) identified \(([\d.]+)%, ([^)]+)\)/);
      return m ? { ref: f.ref, name: m[1], conf: parseFloat(m[2]), basis: m[3] } : null;
    })
    .filter(Boolean)
    .sort((a, b) => b.conf - a.conf);
  const groups = {};
  fs.filter((f) => f.kind === "rsa_key").forEach((f) => {
    const m = f.title.match(
      /^RSA-(\d+) key e=(\d+) \(([^)]+)\), strength (\d+)\/100(?: \(([^)]*)\))?:? ?(.*)$/,
    );
    if (!m) return;
    const k = `${m[1]}|${m[2]}|${m[4]}|${m[5]}|${m[6]}`;
    (groups[k] = groups[k] || {
      bits: +m[1],
      e: +m[2],
      strength: +m[4],
      status: m[5] || "",
      issue: m[6] || "",
      refs: [],
      sev: f.severity,
    }).refs.push(f.ref);
  });
  const rsa = Object.values(groups).sort(
    (a, b) => a.strength - b.strength || b.refs.length - a.refs.length,
  );
  const rsaSum = fs.find((f) => f.kind === "rsa_summary"),
    ent = fs.find((f) => f.kind === "entropy");
  const creds = fs.filter((f) => f.module === "credentials");
  const basisTag = (b) =>
    `<span class="tag ${b.startsWith("implementation") ? "ok" : ""}">${esc(b)}</span>`;
  $("crypto").innerHTML = `
    <h2 style="margin-top:0">Cipher identification</h2>
    <div class="card tablewrap">${
      algos.length
        ? `<table>
      <tr><th>Algorithm</th><th style="width:36%">Confidence</th><th>Evidence basis</th><th>Finding</th></tr>
      ${algos
        .map(
          (a) => `<tr><td><b>${esc(a.name)}</b></td>
        <td>
        <div class="conf">
        <div class="meter"><i style="width:${a.conf}%"></i></div><span class="v">${a.conf.toFixed(1)}%</span></div>
        </td>
        <td>${basisTag(a.basis)}</td><td class="ref">${cite(a.ref)}</td></tr>`,
        )
        .join("")}
    </table>`
        : `<p class="muted" style="margin:0">No cipher signatures found.</p>`
    }
    <p class="note">Confidence is Dempster's rule over the matched signatures, 1 − ∏(1 − wᵢ). "Implementation constants" means the cipher is implemented here; "API/string references only" means it is only named.</p>
    </div>

    <h2>RSA keys found in memory</h2>
    <div class="card tablewrap">${
      rsa.length
        ? `<table>
      <tr>
      <th>Key size</th>
      <th>Exponent</th>
      <th style="width:24%">Strength</th>
      <th>Status and issue</th>
      <th class="num">Keys</th>
      <th>Findings</th>
      </tr>
      ${rsa
        .map(
          (g) => `<tr><td class="mono"><b>${g.bits}</b> bit</td><td class="mono">${g.e}</td>
        <td>
        <div class="conf">
        <div class="meter ${g.strength < 70 ? "bad" : ""}"><i style="width:${g.strength}%"></i></div><span class="v">${g.strength}</span></div>
        </td>
        <td><span class="chip sev-${esc(g.sev)}">${esc(g.sev)}</span> ${esc(g.status)}${g.issue ? `<div class="muted" style="font-size:12.5px;margin-top:3px">${esc(g.issue)}</div>` : ""}</td>
        <td class="num mono">${g.refs.length}</td>
        <td class="ref">${g.refs.slice(0, 3).map(cite).join(" ")}${g.refs.length > 3 ? " …" : ""}</td></tr>`,
        )
        .join("")}
    </table>`
        : `<p class="muted" style="margin:0">No RSA key structures found.</p>`
    }
    ${rsaSum ? `<p class="note">${esc(rsaSum.title)}. ${cite(rsaSum.ref)}</p>` : ""}
    <p class="note">Strength is the NIST SP 800-57 security level scaled to 128 bits = 100. Below 112 bits is disallowed (SP 800-131A); 829 bits or less has been publicly factored (RSA-250).</p>
    </div>

    <div class="grid g2" style="margin-top:14px">
      <div class="card">
      <h3>Encrypted or packed regions</h3>${ent ? `<p class="muted" style="margin:0">${esc(ent.title)} ${cite(ent.ref)}</p>` : `<p class="muted" style="margin:0">None above the 7.2 bits/byte entropy threshold.</p>`}</div>
      <div class="card tablewrap"><h3>Credentials and tokens</h3>${
        creds.length
          ? `<table>${creds
              .map(
                (c) => `<tr>
          <td class="ref">${cite(c.ref)}</td>
          <td><span class="chip sev-${esc(c.severity)}">${esc(c.severity)}</span></td>
          <td class="title">${esc(c.title)}</td>
          </tr>`,
              )
              .join("")}</table>`
          : `<p class="muted" style="margin:0">No JWTs, OAuth tokens or OTP secrets found.</p>`
      }</div>
    </div>`;
  bindCites($("crypto"));
}
