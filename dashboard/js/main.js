/** Entry point: restores the last view and loads the data. */

import "./analyse.js";
import "./cover.js";
import { reload } from "./data.js";
import { drawField } from "./memory-field.js";
import { show } from "./navigation.js";
import { renderDumpViews } from "./sidebar.js";
import { state } from "./state.js";
import { $, esc, store } from "./utils.js";

state.dumpId = store.get("tg-dump");

reload(null, null)
  .then(() => {
    if (!state.data.dumps.some((x) => x.id === state.dumpId)) {
      state.dumpId = (state.data.dumps[0] || {}).id;
      renderDumpViews();
    }
    show(store.get("tg-tab") || "board");
    drawField();
  })
  .catch((e) => {
    $("board").innerHTML =
      `<div class="card">Could not load data from the dashboard server: ${esc(e)}. Start it with <code>python -m triageguard dashboard</code>.</div>`;
  });

window.addEventListener("beforeunload", () => store.set("tg-dump", state.dumpId || ""));
