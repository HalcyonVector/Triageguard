/** Phone menu and cover page. */

import { show } from "./navigation.js";
import { $, esc } from "./utils.js";

const setMenu = (open) => {
  document.body.classList.toggle("menu-open", open);
  $("menubtn").setAttribute("aria-expanded", open);
};

$("menubtn").onclick = () => setMenu(!document.body.classList.contains("menu-open"));

$("scrim").onclick = () => setMenu(false);

$("side").addEventListener("click", (e) => {
  if (e.target.closest("button[data-tab], .dumpbtn")) setMenu(false);
});

$("mlogo").innerHTML = $("sidelogo").innerHTML.replace("<small>memory · crypto triage</small>", "");

$("cvlogo").innerHTML = $("sidelogo").querySelector("svg").outerHTML;

/* cover hexdump: filler bytes from a fixed seed, with real signatures dropped in at fixed rows */
function buildHex() {
  let x = 0x9e3779b9;
  const rnd = () => (x = (x * 1103515245 + 12345) >>> 0) >>> 24;
  const B = (h) => h.split(" ").map((v) => parseInt(v, 16));
  const A = (t) => [...t].map((c) => c.charCodeAt(0));
  const HITS = [
    [
      1,
      A("expand 32-byte k"),
      "var(--accent)",
      "ChaCha20 / Salsa20",
      "",
      "the 16-byte sigma constant",
    ],
    [
      4,
      B("63 7c 77 7b f2 6b 6f c5 30 01 67 2b fe d7 ab 76"),
      "var(--accent2)",
      "AES",
      "",
      "first row of the S-box",
    ],
    [
      7,
      B("30 82 04 a4 02 01 00 02 82 01 01 00 c3 5e 91 0f"),
      "var(--bad)",
      "RSA private key",
      "",
      "PKCS#1 DER header",
    ],
    [10, A("eyJhbGciOiJub25l"), "var(--exposure)", "JWT", "", "header with alg none"],
  ];
  const rows = [],
    base = 0x7ff6a2c10000;
  for (let r = 0; r < 12; r++) {
    const hit = HITS.find((h) => h[0] === r);
    const bytes = hit
      ? hit[1]
      : Array.from({ length: 16 }, () => (r % 5 === 3 ? rnd() & 0x1f : rnd()));
    const hex = bytes.map((v) => v.toString(16).padStart(2, "0"));
    const asc = bytes.map((v) => (v >= 32 && v < 127 ? String.fromCharCode(v) : ".")).join("");
    const off = (base + r * 16).toString(16).slice(-9);
    const d = hit ? `${0.35 + (r / 12) * 3}s` : "0s";
    rows.push(
      `<div class="row${hit ? " hit" : ""}"${hit ? ` style="--c:${hit[2]};--d:${d}"` : ""}><span class="off">${off}</span><span>${hex.slice(0, 8).join(" ")}  ${hex.slice(8).join(" ")}</span><span class="asc">${esc(asc)}</span></div>`,
    );
  }
  $("hex").innerHTML = rows.join("");
  $("hex").style.setProperty("--h", $("hex").offsetHeight + "px");
  $("hits").innerHTML = HITS.map(
    ([r, , c, name, , note]) =>
      `<div style="--c:${c};--d:${0.35 + (r / 12) * 3 + 0.2}s"><b>${name}</b><small>${note}, row ${r}</small></div>`,
  ).join("");
}

buildHex();

function cover(open) {
  $("cover").classList.toggle("gone", !open);
  document.body.style.overflow = open ? "hidden" : "";
  if (open) setMenu(false);
  try {
    sessionStorage.setItem("tg-cover", open ? "" : "seen");
  } catch {
    // storage can be blocked; the cover then simply shows on every visit
  }
}

$("enter").onclick = () => cover(false);

document.querySelectorAll(".appfoot [data-go]").forEach(
  (a) =>
    (a.onclick = (e) => {
      e.preventDefault();
      setMenu(false);
      cover(false);
      show(a.dataset.go);
    }),
);

$("sidelogo").onclick = () => cover(true);

$("sidelogo").onkeydown = (e) => {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    cover(true);
  }
};

$("tocover").onclick = (e) => {
  e.preventDefault();
  cover(true);
};

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") setMenu(false);
});

try {
  if (sessionStorage.getItem("tg-cover") === "seen") cover(false);
  else cover(true);
} catch {
  cover(true);
}
