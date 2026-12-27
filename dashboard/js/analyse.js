/** The "Analyse a dump" dialog and its background job. */

import { reload } from "./data.js";
import { $, esc } from "./utils.js";

let replaceNext = false;

let job = null,
  pollTimer = null,
  envInfo = { llm: false, volatility: true, missing: [], tshark: true };

function envWarn() {
  const w = [];
  if (!envInfo.volatility)
    w.push("Volatility 3 was not found, so process and injected-code extraction would be skipped.");
  if ((envInfo.missing || []).length)
    w.push(`Missing Python packages: ${envInfo.missing.join(", ")}.`);
  if (!w.length) return "";
  return `<div class="warnbox"><b>Setup is incomplete</b>${w.map((x) => `<span>${esc(x)}</span>`).join("")}
    <span>Close the dashboard and start it with <code>TriageGuard.bat</code> in the project folder; it installs what is missing.</span></div>`;
}

function openAnalyse() {
  fetch("/api/env")
    .then((r) => r.json())
    .then((e) => {
      envInfo = e;
    })
    .catch(() => {})
    .finally(() => {
      if (job && job.status === "running") return showJob();
      replaceNext = false;
      $("dlgbody").innerHTML = `
      <h3 id="dlgtitle">Analyse a memory dump</h3>
      <p>Runs the whole pipeline on a file on this computer, then adds it to the board. Large images take a while; you can close this window and come back.</p>
      ${envWarn()}
      <form id="af" class="dlg" style="padding:0">
        <div class="field"><label for="a-dump">Memory image</label><input id="a-dump" required placeholder="D:\\data\\case\\memory.raw" autocomplete="off"><small>Full path. Hold Shift, right-click the file, "Copy as path", and paste here.</small></div>
        <div class="field"><label for="a-pcap">Network capture (optional)</label><input id="a-pcap" placeholder="D:\\data\\case\\traffic.pcap" autocomplete="off"></div>
        <div class="row2">
          <div class="field"><label for="a-title">Display name</label><input id="a-title" placeholder="Windows 10 (my VM)"></div>
          <div class="field"><label for="a-name">Short name</label><input id="a-name" placeholder="from the file name"><small>Folder under results/dumps</small></div>
        </div>
        <div class="field"><label for="a-os">Operating system (optional)</label><input id="a-os" placeholder="Windows 10, x64"></div>
        <label class="check"><input type="checkbox" id="a-llm" ${envInfo.llm ? "checked" : "disabled"}> Also write the defended LLM report ${envInfo.llm ? "" : '<span class="muted">(add GROQ_API_KEY=... to a .env file in the project folder, then restart)</span>'}</label>
        <div class="err" id="a-err"></div>
        <div class="btns"><button class="ghost" type="button" id="a-cancel">Cancel</button><button class="primary" type="submit" id="a-go">Start analysis</button></div>
      </form>`;
      $("a-cancel").onclick = () => $("dlg").close();
      $("af").onsubmit = (ev) => {
        ev.preventDefault();
        const body = {
          dump: $("a-dump").value,
          pcap: $("a-pcap").value,
          title: $("a-title").value,
          name: $("a-name").value,
          os: $("a-os").value,
          llm: $("a-llm").checked,
          replace: replaceNext,
        };
        $("a-go").disabled = true;
        $("a-err").textContent = "";
        fetch("/api/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        })
          .then((r) => r.json())
          .then((res) => {
            if (res.error) {
              $("a-err").textContent = res.error;
              $("a-go").disabled = false;
              if (/already exists/.test(res.error)) {
                const b = document.createElement("button");
                b.type = "button";
                b.className = "ghost";
                b.textContent = "Replace it";
                b.onclick = () => {
                  replaceNext = true;
                  $("a-err").textContent = "";
                  $("a-go").click();
                };
                $("a-err").append(" ", b);
              }
              return;
            }
            job = { id: res.job, status: "running", stage: "Starting", log: [] };
            showJob();
            poll();
          })
          .catch((e) => {
            $("a-err").textContent = "Could not reach the dashboard server: " + e;
            $("a-go").disabled = false;
          });
      };
      if (!$("dlg").open) $("dlg").showModal();
      $("a-dump").focus();
    });
}

const JOB_STEPS = [
  "Extract (Volatility 3)",
  "Static + crypto",
  "Credentials + network",
  "Export to the board",
];

function jobStep(j) {
  if (j.status === "done") return 4;
  if (j.stage === "Exporting" || j.stage === "Writing the LLM report") return 3;
  const m = [...j.log]
    .reverse()
    .map((l) => l.match(/^\[(\d)\/6\]/))
    .find(Boolean);
  const k = m ? +m[1] : 0;
  return k >= 4 ? 2 : k >= 2 ? 1 : 0;
}

function showJob() {
  const j = job,
    st = jobStep(j);
  $("dlgbody").innerHTML = `
    <h3 id="dlgtitle">${j.status === "done" ? "Analysis finished" : j.status === "failed" ? "Analysis stopped" : "Analysing…"}</h3>
    <div class="steps">${JOB_STEPS.map((s, i) => `<div class="${i < st ? "ok" : i === st && j.status === "running" ? "now" : ""}">${s}</div>`).join("")}</div>
    <p>${j.status === "failed" ? `<span class="err">${esc(j.error)}</span>` : esc(j.stage)}</p>
    <pre class="logbox" id="logbox">${esc((j.log || []).join("\n"))}</pre>
    <div class="btns">${j.status === "done" ? `<button class="primary" type="button" id="j-open">Open the new dump</button>` : ""}
      <button class="ghost" type="button" id="j-close">${j.status === "running" ? "Hide (keeps running)" : "Close"}</button></div>`;
  const lb = $("logbox");
  lb.scrollTop = lb.scrollHeight;
  $("j-close").onclick = () => $("dlg").close();
  if ($("j-open"))
    $("j-open").onclick = () => {
      $("dlg").close();
      reload(j.name, "summary");
      job = null;
    };
  if (!$("dlg").open) $("dlg").showModal();
  $("addbtn").textContent = j.status === "running" ? "Analysis running…" : "Analyse a dump";
}

function poll() {
  clearTimeout(pollTimer);
  fetch("/api/jobs/" + job.id)
    .then((r) => r.json())
    .then((j) => {
      job = j;
      if ($("dlg").open) showJob();
      else
        $("addbtn").textContent = j.status === "running" ? "Analysis running…" : "Analyse a dump";
      if (j.status === "running") pollTimer = setTimeout(poll, 1500);
      else if (j.status === "done") reload(null, null);
    })
    .catch(() => {
      pollTimer = setTimeout(poll, 4000);
    });
}

$("addbtn").onclick = openAnalyse;
