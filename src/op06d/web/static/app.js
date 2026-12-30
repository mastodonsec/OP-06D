// SPDX-License-Identifier: AGPL-3.0-or-later
// A finding's row opens and closes its details. Listens on the document, so it also covers rows htmx swaps in.
"use strict";
document.addEventListener("click", function (event) {
  const row = event.target.closest("[data-row]");
  if (!row || event.target.closest("a") || String(window.getSelection())) return;
  const button = row.querySelector(".toggle");
  const detail = document.getElementById(button.getAttribute("aria-controls"));
  detail.hidden = !detail.hidden;
  button.setAttribute("aria-expanded", String(!detail.hidden));
});
