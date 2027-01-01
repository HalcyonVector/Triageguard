/** Cover picture: a wall of memory with a few real finds lit at their real addresses. */

import { cover } from "./cover.js";
import { openDrawer } from "./drawer.js";
import { renderDumpViews } from "./sidebar.js";
import { state } from "./state.js";
import { $, esc } from "./utils.js";

const ascii = (text) => [...text].map((c) => c.charCodeAt(0));
const bytes = (hex) => hex.split(" ").map((pair) => parseInt(pair, 16));

/** What each detector looks for. `row` and `column` are shares of the field. */
const FINDS = [
  {
    dump: "linux",
    title: /^AES identified .*implementation/,
    pattern: bytes("63 7c 77 7b f2 6b 6f c5 30 01"), // start of the AES S-box
    says: "AES cipher code",
    colour: "var(--accent2)",
    row: 0.14,
    column: 0.66,
  },
  {
    dump: "redline",
    title: /^RSA-512 key .*CAPI blob.*broken/,
    severity: "critical",
    pattern: [...ascii("RSA1"), ...bytes("00 02 00 00 01 00 01 00")], // magic, 512 bits, e=65537
    says: "RSA-512 key that can be broken",
    colour: "var(--bad)",
    row: 0.34,
    column: 0.53,
  },
  {
    dump: "brave",
    title: /^JWT /,
    pattern: ascii("eyJhbG"),
    says: "Login token, guessable offline",
    colour: "var(--exposure)",
    row: 0.55,
    column: 0.7,
  },
  {
    dump: "seized",
    title: /^ChaCha20.*implementation/,
    pattern: ascii("expand 32-byte k"),
    says: "ChaCha20 cipher code",
    colour: "var(--accent)",
    row: 0.76,
    column: 0.56,
  },
];

const hex = (values) => values.map((v) => v.toString(16).padStart(2, "0")).join(" ");

/** The same filler on every visit. Runs of zeros, as in real memory, keep it from looking even. */
function fillerRows(rows, columns) {
  let seed = 0x9e3779b9;
  const next = () => (seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) >>> 24;
  let zeros = 0;
  const value = () => {
    if (zeros > 0) return zeros-- && 0;
    if (next() > 244) zeros = next() % 24;
    return next();
  };
  return Array.from({ length: rows }, () => hex(Array.from({ length: columns }, value))).join("\n");
}

function lookUp(find) {
  const dump = state.data?.dumps.find((d) => d.id === find.dump);
  const finding = dump?.findings.find(
    (f) => find.title.test(f.title) && (!find.severity || f.severity === find.severity),
  );
  return finding && { dump, finding };
}

function findHtml(find, rows, columns) {
  const hit = lookUp(find);
  if (!hit) return "";
  const row = Math.round(find.row * rows);
  const column = Math.min(Math.round(find.column * columns), columns - find.pattern.length - 1);
  const name = hit.dump.meta.title || hit.dump.id;
  return `<button class="find" type="button" data-find="${esc(hit.dump.id)}|${esc(hit.finding.ref)}"
    style="--c: ${find.colour}; --row: ${row}; --column: ${Math.max(column, 1)}; --at: ${find.row}">
    <span class="raw" aria-hidden="true">${hex(find.pattern)}</span>
    <span class="about"><b>${find.says}</b> <small>${esc(name)}, at ${esc(hit.finding.location)}</small></span>
  </button>`;
}

/** Move a find left, by whole bytes so it stays on the grid, when its label would be cut off. */
function keepInside(button, fieldWidth, byteWidth) {
  const over = button.offsetLeft + button.offsetWidth + byteWidth - fieldWidth;
  if (over <= 0) return;
  const column = Number(button.style.getPropertyValue("--column"));
  button.style.setProperty("--column", Math.max(1, column - Math.ceil(over / byteWidth)));
}

function openFind(button) {
  const [id, ref] = button.dataset.find.split("|");
  if (state.dumpId !== id) {
    state.dumpId = id;
    renderDumpViews();
  }
  cover(false);
  openDrawer(ref);
}

/** How far right the cover's words reach, so no bytes are drawn behind them. */
function textEnd() {
  const range = document.createRange();
  const rights = [...document.querySelectorAll(".cvsay h1, .cvsay .lede, .cv .note")].map(
    (text) => {
      range.selectNodeContents(text);
      return range.getBoundingClientRect().right;
    },
  );
  return Math.max(...rights);
}

export function drawField() {
  const field = $("field");
  $("cvcount").textContent = state.data?.dumps.length ?? "";
  field.style.setProperty("--text-end", `${textEnd()}px`);
  field.innerHTML = `<pre class="bytes" aria-hidden="true">00 </pre>`;
  const sample = field.firstElementChild;
  const style = getComputedStyle(sample);
  const range = document.createRange();
  range.selectNodeContents(sample);
  const byteWidth = range.getBoundingClientRect().width;
  const columns = Math.ceil(field.clientWidth / byteWidth) + 1;
  const rows = Math.ceil(field.clientHeight / parseFloat(style.lineHeight));
  const filler = fillerRows(rows, columns);
  field.innerHTML = `<pre class="bytes" aria-hidden="true">${filler}</pre>
    <pre class="bytes lens" aria-hidden="true">${filler}</pre>
    <i class="scan" aria-hidden="true"></i>
    ${FINDS.map((find) => findHtml(find, rows, columns)).join("")}`;
  field.querySelectorAll(".find").forEach((button) => {
    keepInside(button, field.clientWidth, byteWidth);
    button.onclick = () => openFind(button);
  });
}

// the bytes near the pointer brighten, like running a finger along the dump
$("cover").addEventListener("pointermove", (e) => {
  const box = $("field").getBoundingClientRect();
  $("field").style.setProperty("--x", `${e.clientX - box.left}px`);
  $("field").style.setProperty("--y", `${e.clientY - box.top}px`);
});

let waiting = 0;
window.addEventListener("resize", () => {
  cancelAnimationFrame(waiting);
  waiting = requestAnimationFrame(() => {
    $("field").classList.add("still"); // the lights come on once, not on every resize
    drawField();
  });
});
