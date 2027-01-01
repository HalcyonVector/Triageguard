/** "How TriageGuard works": the five stages as plain rows. */

import { esc } from "./utils.js";

/* stage: [name, what it does, what it passes on, [[tool, how, what it gives, score it feeds, module]]] */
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
        "AES, DES, ChaCha20, ECC",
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
        "findings F1 to Fn",
        "accent2",
        null,
      ],
      [
        "Defended LLM report",
        "Sanitised input, mandatory citations, numeric cross-check, one retry.",
        "the report and its validation",
        "accent2",
        null,
      ],
    ],
  ],
];

const SCORE_COLOUR = { compromise: "var(--compromise)", exposure: "var(--exposure)" };

const sentence = (text) => esc(text).replace(/\.$/, "");

function toolHtml([tool, how, gives, score, module], found) {
  const count = module
    ? `<span class="found" style="color:${SCORE_COLOUR[score]}">${found[module] || 0} found</span>`
    : "";
  return `<li><b>${esc(tool)}</b><span>${sentence(how)}. Gives ${esc(gives)}.</span>${count}</li>`;
}

export function pipelineHtml(d) {
  const found = {};
  d.findings.forEach((f) => (found[f.module] = (found[f.module] || 0) + 1));
  const rows = STAGES.map(
    ([stage, does, passesOn, tools]) => `<li class="stagerow">
      <div><h3>${esc(stage)}</h3><p>${esc(does)}${passesOn ? ` Passes on ${esc(passesOn)}.` : ""}</p></div>
      <ul>${tools.map((tool) => toolHtml(tool, found)).join("")}</ul>
    </li>`,
  );
  return `<ol class="pipeline">${rows.join("")}</ol>
    <p class="note">Counts are for ${esc(d.meta.title || d.id)}.
      <span style="color:var(--compromise)">Red</span> ones feed the compromise score,
      <span style="color:var(--exposure)">yellow</span> ones the crypto exposure score.</p>`;
}
