/** Validation view: benchmark, lab dumps and recovered keys. */

import { openDrawer } from "./drawer.js";
import { recovered } from "./findings-helpers.js";
import { renderDumpViews } from "./sidebar.js";
import { state } from "./state.js";
import { $, esc } from "./utils.js";

function benchHtml() {
  const B = state.data.benchmark;
  if (!B) return "";
  const r = (x) => `${x.hit}/${x.n}`;
  const rows = [
    [
      "Cipher in use is identified",
      r(B.cipher_id_recall),
      (B.cipher_id_recall.hit === B.cipher_id_recall.n
        ? "Every cipher in use was found, X25519 included (by its field constants, which OpenSSL keeps as limbs)."
        : "Misses are listed in cases.csv.") +
        " Every OpenSSL process also lights up ciphers it never used: constants say what a process can do, not what it did.",
    ],
    [
      "Control process flagged",
      r(B.cipher_id_control_flags),
      "ChaCha20's constant is inside the Python interpreter itself, so even a process with no crypto library shows it",
    ],
    [
      "Live AES key read back",
      r(B.aes_live_recall),
      "AES-128-CTR and AES-256-GCM contexts, key found by its schedule",
    ],
    [
      "AES key after the context is freed",
      r(B.aes_freed_found),
      "OpenSSL wipes the schedule when it frees the context",
    ],
    [
      "False AES keys in the control processes",
      String(B.aes_control_false_keys),
      "each holds 8 MB of random bytes and no crypto library",
    ],
    ...(B.chacha_live_recall
      ? [
          [
            "Live ChaCha20 key read back",
            r(B.chacha_live_recall),
            "Found in OpenSSL's ChaCha20 context; random nonce each trial",
          ],
          [
            "ChaCha20 key proven by its keystream",
            r(B.chacha_partial_verified),
            "When a partial block is pending, ChaCha20(key, counter - 1, nonce) equals the stored keystream, so the key is certain",
          ],
          [
            "ChaCha20 key after the context is freed",
            r(B.chacha_freed_found),
            "OpenSSL wipes the context on free, as with AES",
          ],
          [
            "Other ChaCha20 states in the control processes",
            String(B.chacha_control_other_keys),
            "One per process: Python 3.13's allocator (mimalloc) seeds its PRNG with a real ChaCha20 state. A true hit, just not the program's key",
          ],
        ]
      : []),
    [
      "RSA private key from primes, key in use",
      r(B.rsa_live_recovered),
      "OpenSSL keeps p and q as 64-bit limbs; rebuilt from the public key alone",
    ],
    [
      "RSA private key after the key is freed",
      r(B.rsa_freed_recovered),
      "OpenSSL clears the primes on free, unlike Windows 7 CryptoAPI in the WannaCry dump",
    ],
  ];
  return `<h2>Benchmark: processes we control</h2>
    <div class="card tablewrap">
    <p class="muted" style="margin:0 0 10px;font-size:13.5px">Processes we start ourselves with a known cipher and a fresh synthetic key, ${B.trials} trials each, read from memory and run through the same detectors. Run it again with <code>python -m triageguard benchmark</code> (Linux or WSL).</p>
    <table>
    <tr>
    <th>Check</th>
    <th>Result</th>
    <th>What it shows</th>
    </tr>${rows
      .map(
        (x) => `<tr>
    <td>${x[0]}</td>
    <td class="mono" style="white-space:nowrap">${x[1]}</td>
    <td class="muted" style="font-size:13px">${x[2]}</td>
    </tr>`,
      )
      .join("")}</table>
    </div>`;
}

const CHECKS = {
  key_scanned: "picked for key scan",
  cipher_identified: "cipher identified",
  aes_key_recovered: "AES key recovered",
  chacha20_key_recovered: "ChaCha20 key recovered",
  rsa_private_key_recovered: "RSA private key rebuilt",
  small_e_flagged: "e=3 flagged",
};

const tick = (ok, label) =>
  `<span class="gt ${ok === null ? "" : ok ? "ok" : "no"}">${ok === null ? "~" : ok ? "✓" : "✗"} ${esc(label)}</span>`;

function labHtml(d) {
  const G = d.ground_truth;
  return `<div class="card tablewrap">
  <h3>${esc(d.meta.title || d.id)} <span class="mono" style="color:${G.passed === G.checks ? "var(--accent)" : "var(--bad)"}">${G.passed}/${G.checks}</span></h3>
    <p class="muted" style="margin:0 0 10px;font-size:13.5px">We started these processes inside the VM with fresh random keys and wrote the answers down before the capture${G.kernel ? ` (kernel ${esc(G.kernel)})` : ""}. The full pipeline then ran on the dump with no access to the answers.</p>
    <table><tr><th>Process</th><th>Planted</th><th>Checks</th><th>Other keys</th></tr>${G.cases
      .map(
        (c) => `<tr>
        <td class="mono">${esc(c.process)} <span class="muted">${esc(c.pid)}</span></td>
        <td>${esc(c.planted === "none" ? "nothing (control)" : c.planted)}</td>
      <td>${
        c.planted === "none"
          ? tick(!c.false_alarm, "no false alarm")
          : Object.keys(CHECKS)
              .filter((k) => k in c)
              .map((k) => tick(c[k], CHECKS[k]))
              .join(" ")
      }</td>
      <td class="mono muted">${esc(c.other_aes_keys || "")}</td></tr>`,
      )
      .join("")}</table>
    ${G.cases.some((c) => c.other_aes_keys) ? '<p class="note">Other keys: extra AES-256 schedules in the RSA processes, from OpenSSL\'s random generator (CTR-DRBG). They are real AES keys, just not ones we planted.</p>' : ""}</div>`;
}

const KEY_RE =
  /^(\S+) (?:private )?key of (.+?) \(PID (\d+)\) recovered from (.+?) at (0x[0-9a-f]+)/;

function keyRows() {
  return state.data.dumps.flatMap((d) =>
    recovered(d.findings).map((f) => {
      const m = KEY_RE.exec(f.title) || [];
      const cipher = m[1] || f.title.split(" ")[0],
        proc = m[2] || "",
        pid = +(m[3] || 0),
        how = m[4] || "";
      const proof =
        f.kind === "key_recovered"
          ? "prime divides n, round trip"
          : f.kind === "aes_key"
            ? "full key schedule matches"
            : /confirmed against its keystream/.test(f.title)
              ? "keystream matches"
              : "context layout";
      const gt = d.ground_truth && d.ground_truth.cases.find((c) => c.pid === pid);
      const planted = gt
        ? (/^AES/.test(cipher) &&
            /^AES/.test(gt.planted) &&
            gt.aes_key_recovered &&
            proc === gt.process) ||
          (/^ChaCha20|^Salsa20/.test(cipher) && gt.chacha20_key_recovered) ||
          (/^RSA/.test(cipher) && gt.planted === "RSA")
        : false;
      return {
        d,
        f,
        cipher,
        proc,
        pid,
        how,
        proof,
        source: d.ground_truth ? (planted ? "planted" : "not planted") : "real dump",
      };
    }),
  );
}

function keysHtml() {
  const rows = keyRows();
  if (!rows.length) return "";
  return `<h2>Every key recovered from memory</h2>
    <div class="card tablewrap">
    <p class="muted" style="margin:0 0 10px;font-size:13.5px">${rows.length} keys across ${new Set(rows.map((r) => r.d.id)).size} dumps. Key material is never stored, only a short fingerprint. Click a row for the finding.</p>
    <table><tr><th>Key</th><th>Process</th><th>Dump</th><th>Found in</th><th>Proof</th><th>Source</th></tr>${rows
      .map(
        (r) => `<tr class="clickrow" data-open="${esc(r.d.id)}|${esc(r.f.ref)}">
      <td class="mono" style="white-space:nowrap">${esc(r.cipher)}</td>
      <td class="mono">${esc(r.proc)} <span class="muted">${r.pid || ""}</span></td>
      <td>${esc(r.d.meta.title || r.d.id)}</td><td class="muted" style="font-size:13px">${esc(r.how)}</td>
      <td style="white-space:nowrap">${tick(r.proof === "context layout" ? null : true, r.proof)}</td>
      <td style="white-space:nowrap" class="muted">${esc(r.source)}</td></tr>`,
      )
      .join("")}</table></div>`;
}

export function renderValidation() {
  const B = state.data.benchmark,
    labs = state.data.dumps.filter((d) => d.ground_truth);
  const passed = labs.reduce((s, d) => s + d.ground_truth.passed, 0),
    checks = labs.reduce((s, d) => s + d.ground_truth.checks, 0);
  const real = state.data.dumps.filter(
    (d) => !d.ground_truth && d.findings.some((f) => f.kind === "key_recovered"),
  );
  const rebuilt = real.flatMap((d) =>
    d.findings.filter((f) => f.kind === "key_recovered").map((f) => ({ ...f, dump: d })),
  );
  const live = B
    ? [B.aes_live_recall, B.chacha_live_recall, B.rsa_live_recovered].filter(Boolean)
    : [];
  const blobs = rebuilt.filter((f) => /private key blob/.test(f.title)).length,
    primes = rebuilt.length - blobs;
  const kpi = (k, v, sub) =>
    `<div class="kpi"><div class="k">${k}</div><div class="v">${v}</div><div class="s">${sub}</div></div>`;
  $("validation").innerHTML = `
    <div class="card kpis">
      ${kpi("Lab checks passed", checks ? `${passed}/${checks}` : "n/a", `${labs.length} dump${labs.length === 1 ? "" : "s"} with planted keys`)}
      ${kpi("Live keys read back", live.length ? `${live.reduce((s, x) => s + x.hit, 0)}/${live.reduce((s, x) => s + x.n, 0)}` : "n/a", "benchmark, AES + ChaCha20 + RSA")}
      ${kpi("Keys rebuilt from real malware", rebuilt.length, real.map((d) => esc(d.meta.title || d.id)).join(", ") || "none yet")}
      ${kpi("False AES keys in controls", B ? B.aes_control_false_keys : "n/a", "8 MB of random bytes each")}
    </div>
    <h2>Lab dumps scored against planted keys</h2>
    ${labs.map(labHtml).join("") || '<p class="muted">No lab dump yet.</p>'}
    <h2>Real malware</h2>
    <div class="card realmw"><div class="rmstats">
        ${[
          [rebuilt.length, `RSA private key${rebuilt.length === 1 ? "" : "s"} rebuilt`],
          [blobs, "from CryptoAPI blobs"],
          [primes, "from leftover primes"],
        ]
          .map(([n, l]) => `<div class="rmstat"><b>${n}</b><span>${l}</span></div>`)
          .join("")}
      </div>
      <p class="muted" style="margin:0;font-size:13.5px">Every rebuilt key is checked twice: the prime found in memory divides the public modulus, and the rebuilt private key undoes what the public key encrypts. So a hit here cannot be a false positive. ${blobs ? `${blobs} came from CryptoAPI private-key blobs still in memory` : ""}${blobs && primes ? " and " : ""}${primes ? `${primes} from primes left behind after the key was used, the flaw WannaKiwi used against WannaCry on Windows 7` : ""}. Each one is in the table below.</p>
</div>
    ${keysHtml()}
    ${benchHtml()}
    <p class="note">Constraints: public datasets and synthetic keys and tokens only, no live malware execution, no real credentials.</p>`;
  $("validation")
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
