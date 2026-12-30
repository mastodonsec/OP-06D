// SPDX-License-Identifier: AGPL-3.0-or-later
// A finding's row opens and closes its details, and a "?" button shows its help. Listens on the document, so it
// also covers what htmx swaps in.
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

document.addEventListener("click", function (event) {
  const help = helpOf(event.target);
  if (help) {
    if (!event.target.closest(".help-button")) return;
    event.preventDefault(); // the button's own action would close what hover or focus has just opened
    openHelp(help);
    return;
  }
  const row = event.target.closest("[data-row]");
  if (!row || event.target.closest("a") || String(window.getSelection())) return;
  const button = row.querySelector(".toggle");
  const detail = document.getElementById(button.getAttribute("aria-controls"));
  detail.hidden = !detail.hidden;
  button.setAttribute("aria-expanded", String(!detail.hidden));
});
