/** Phone menu and cover page. */

import { show } from "./navigation.js";
import { $ } from "./utils.js";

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

export function cover(open) {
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
