// Dark is the default. This applies the visitor's saved choice before first paint (loaded in <head>) and
// wires the header button. The choice stays in this browser only; nothing is sent to the server.
// shortcut: two states (dark/light), no "follow the system" option; add one if asked.
const KEY = "secbrief-theme";
const root = document.documentElement;
try {
  if (localStorage.getItem(KEY) === "light") root.dataset.theme = "light";
} catch (_) { /* storage blocked: stay on the default */ }

document.addEventListener("DOMContentLoaded", () => {
  const button = document.getElementById("theme-toggle");
  if (!button) return;
  const sync = () => button.setAttribute("aria-pressed", String(root.dataset.theme === "light"));
  button.hidden = false; // without JavaScript there is nothing to toggle, so it stays hidden
  sync();
  button.addEventListener("click", () => {
    root.dataset.theme = root.dataset.theme === "light" ? "dark" : "light";
    sync();
    try { localStorage.setItem(KEY, root.dataset.theme); } catch (_) { /* not saved: applies to this visit only */ }
  });
});
