"use strict";

document.querySelector(".filters")?.addEventListener("change", (event) => {
  if (event.target instanceof HTMLSelectElement) event.currentTarget.requestSubmit();
});

document.addEventListener("keydown", (event) => {
  if (event.defaultPrevented || event.isComposing || event.altKey || event.ctrlKey ||
      event.metaKey || event.shiftKey || event.repeat ||
      event.target.closest("input, select, textarea, button, summary, [contenteditable]")) return;
  const selector = { j: 'main a[rel="next"]', k: 'main a[rel="prev"]', Escape: "#back" }[event.key];
  if (event.key === "/") {
    const search = document.querySelector("#search");
    if (search) {
      event.preventDefault();
      search.focus();
    }
  } else if (selector) {
    const link = document.querySelector(selector);
    if (link) {
      event.preventDefault();
      link.click();
    }
  }
});
