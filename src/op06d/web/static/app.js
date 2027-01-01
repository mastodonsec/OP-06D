// SPDX-License-Identifier: AGPL-3.0-or-later
// A finding's row opens and closes its details, and a "?" button shows its help. Listens on the document, so it
// also covers what htmx swaps in. A part that fetches itself again waits while one of its help texts is open.
"use strict";
const GAP = 8; // pixels between a help text, its button and the window's edges
let helpTimer = 0;

function helpOf(node) {
  return node instanceof Element ? node.closest(".help") : null;
}

function placeHelp(help) {
  const text = help.querySelector(".help-text");
  text.style.inset = "auto";
  text.style.margin = "0";
  const button = help.querySelector(".help-button").getBoundingClientRect();
  const size = text.getBoundingClientRect();
  const view = document.documentElement;
  const above = button.top - GAP - size.height;
  let top = button.bottom + GAP;
  if (top + size.height > view.clientHeight - GAP) top = above >= GAP ? above : view.clientHeight - GAP - size.height;
  text.style.left = Math.max(GAP, Math.min(button.left, view.clientWidth - GAP - size.width)) + "px";
  text.style.top = Math.max(GAP, top) + "px";
}

function openHelp(help) {
  clearTimeout(helpTimer);
  if (!help.isConnected) return;
  const text = help.querySelector(".help-text");
  if (!text.matches(":popover-open")) text.showPopover(); // closes any other; Esc and a click elsewhere close it
  placeHelp(help);
}

function closeHelp(help) {
  clearTimeout(helpTimer);
  const text = help.querySelector(".help-text");
  if (text.matches(":popover-open")) text.hidePopover();
}

function placeOpenHelp() {
  const text = document.querySelector(".help-text:popover-open");
  if (text) placeHelp(text.closest(".help"));
}

document.addEventListener("pointerover", function (event) {
  const help = helpOf(event.target);
  if (!help || event.pointerType === "touch" || help === helpOf(event.relatedTarget)) return;
  clearTimeout(helpTimer);
  helpTimer = setTimeout(openHelp, 100, help);
});
document.addEventListener("pointerout", function (event) {
  const help = helpOf(event.target);
  if (!help || event.pointerType === "touch" || help === helpOf(event.relatedTarget)) return;
  clearTimeout(helpTimer);
  helpTimer = setTimeout(closeHelp, 200, help); // time to reach the text
});
document.addEventListener("focusin", function (event) {
  if (event.target.matches(".help-button:focus-visible")) openHelp(helpOf(event.target));
});
document.addEventListener("focusout", function (event) {
  const help = helpOf(event.target);
  if (help && help !== helpOf(event.relatedTarget) && !help.matches(":hover")) closeHelp(help);
});
document.addEventListener("scroll", placeOpenHelp, { capture: true, passive: true });
window.addEventListener("resize", placeOpenHelp);

// The activity list works like a terminal: at its end it follows the newest line, and above it the lines being read
// stay where they are. "Jump to latest" is there only while the list does not follow.
const followed = new WeakSet(); // the lists that were put at their end once

function atEnd(list) {
  return list.scrollHeight - list.clientHeight - list.scrollTop < 4;
}

function toEnd(list) {
  list.scrollTop = list.scrollHeight;
}

function showJump(list) {
  const button = document.getElementById("activity-jump");
  const hide = atEnd(list);
  if (hide && document.activeElement === button) list.focus({ preventScroll: true }); // not lost with the button
  button.hidden = hide;
}

function keyOf(line) {
  return line.dataset.line + " " + line.textContent;
}

function addLines(list, fresh) {
  const lines = [...fresh.children];
  if (!lines.length) return; // the log cannot be read now: keep what is there
  const follow = atEnd(list);
  const kept = new Set(lines.map(keyOf));
  const have = new Set([...list.children].map(keyOf));
  const top = list.getBoundingClientRect().top + list.clientTop;
  const reading = follow ? null : [...list.children].find((line) => line.getBoundingClientRect().bottom > top);
  const before = reading ? reading.getBoundingClientRect().top : 0;
  for (const line of [...list.children]) {
    if (line === reading) break; // what is read, and all below it, stays
    if (!kept.has(keyOf(line))) line.remove();
  }
  list.append(...lines.slice(lines.findLastIndex((line) => have.has(keyOf(line))) + 1));
  if (follow) toEnd(list);
  else if (reading) list.scrollTop += reading.getBoundingClientRect().top - before;
  showJump(list);
}

function updateNow(part, answer) {
  // The new state around the list, and the new lines in it. False when the part must be swapped as a whole.
  const next = new DOMParser().parseFromString(answer, "text/html").getElementById("now");
  const log = part.querySelector("#activity-log");
  const nextLog = next && next.querySelector("#activity-log");
  if (!log || !nextLog) return false;
  for (const child of [...part.children]) if (child !== log) child.remove();
  while (next.firstElementChild !== nextLog) log.before(next.firstElementChild);
  addLines(log.querySelector("#activity"), nextLog.querySelector("#activity"));
  return true;
}

document.addEventListener("htmx:load", function () { // the page, and whatever is swapped into it
  const list = document.getElementById("activity");
  if (!list || followed.has(list)) return;
  followed.add(list);
  toEnd(list);
  showJump(list);
});
document.addEventListener("scroll", function (event) {
  if (event.target.id === "activity") showJump(event.target);
}, { capture: true, passive: true });
window.addEventListener("resize", function () {
  const list = document.getElementById("activity");
  if (!list) return;
  if (document.getElementById("activity-jump").hidden) toEnd(list); // it followed before the lines wrapped anew
  showJump(list);
});

function beingRead(part) {
  return part.matches('[hx-trigger^="every"]') && part.querySelector(".help-text:popover-open") !== null;
}

document.addEventListener("htmx:beforeRequest", function (event) {
  if (beingRead(event.target)) event.preventDefault(); // it asks again two seconds later
});
document.addEventListener("htmx:beforeSwap", function (event) {
  if (beingRead(event.target)) event.detail.shouldSwap = false;
  if (event.target.id === "now" && updateNow(event.target, event.detail.serverResponse)) event.detail.shouldSwap = false;
  if (event.target.id === "results" && event.detail.xhr.status >= 400) { // keep the table, and try again
    event.detail.shouldSwap = false;
    setTimeout(function () { htmx.trigger(document.body, "run-ended"); }, 2000);
  }
});

document.addEventListener("click", function (event) {
  const help = helpOf(event.target);
  if (help) {
    if (!event.target.closest(".help-button")) return;
    event.preventDefault(); // the button's own action would close what hover or focus has just opened
    openHelp(help);
    return;
  }
  if (event.target.closest("#activity-jump")) {
    const list = document.getElementById("activity");
    toEnd(list);
    showJump(list);
    return;
  }
  const row = event.target.closest("[data-row]");
  if (!row || event.target.closest("a") || String(window.getSelection())) return;
  const button = row.querySelector(".toggle");
  const detail = document.getElementById(button.getAttribute("aria-controls"));
  detail.hidden = !detail.hidden;
  button.setAttribute("aria-expanded", String(!detail.hidden));
});
