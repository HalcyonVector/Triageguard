/** Loading data from the local server or the static site build. */

import { renderMethods } from "./methods.js";
import { show } from "./navigation.js";
import { renderRedteam } from "./redteam.js";
import { renderDumpViews } from "./sidebar.js";
import { state } from "./state.js";
import { $ } from "./utils.js";
import { renderValidation } from "./validation.js";

// GitHub Pages has no server: the site build sets data-static on <html>, and the page
// then reads the data.json next to it, read-only.
let isStatic = document.documentElement.dataset.static === "true";

function getStatic() {
  return fetch("data.json").then((r) => {
    if (!r.ok) throw new Error(r.status);
    isStatic = true;
    $("addbtn").style.display = "none";
    return r.json();
  });
}

function getData() {
  if (isStatic) return getStatic();
  return fetch("/api/data")
    .then((r) => {
      if (!r.ok) throw new Error(r.status);
      return r.json();
    })
    .catch(getStatic);
}

export function reload(selectId, goTab) {
  return getData().then((d) => {
    state.data = Object.assign({ dumps: [], rounds: [], techniques: {} }, d);
    if (selectId && state.data.dumps.some((x) => x.id === selectId)) state.dumpId = selectId;
    renderDumpViews();
    renderRedteam();
    renderValidation();
    renderMethods();
    if (goTab) show(goTab);
  });
}
