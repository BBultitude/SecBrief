// Dark is the default. The visitor's choice is Dark, Light or System (follow the operating system).
// This applies it before first paint (loaded in <head>) and wires the header button. The choice stays in
// this browser only; nothing is sent to the server. data-theme always holds the resolved value (dark or
// light), so the stylesheet needs only two palettes.
(() => {
  const KEY = "secbrief-theme";
  const CHOICES = ["dark", "light", "system"];
  const NAMES = { dark: "Dark", light: "Light", system: "System" };
  const root = document.documentElement;
  const light = typeof matchMedia === "function" ? matchMedia("(prefers-color-scheme: light)") : null;

  let choice = "dark"; // absent, invalid or unreadable storage: dark
  try {
    const saved = localStorage.getItem(KEY);
    if (CHOICES.includes(saved)) choice = saved;
  } catch (_) { /* storage blocked: stay on the default */ }

  const apply = () => {
    root.dataset.theme = choice === "light" || (choice === "system" && light && light.matches) ? "light" : "dark";
  };
  apply();
  if (light) light.addEventListener("change", () => { if (choice === "system") apply(); });

  document.addEventListener("DOMContentLoaded", () => {
    const button = document.getElementById("theme-toggle");
    if (!button) return;
    const status = document.getElementById("theme-status");
    const sync = () => {
      button.dataset.state = choice;
      button.setAttribute("aria-label", "Theme: " + NAMES[choice]);
    };
    button.hidden = false; // without JavaScript there is nothing to toggle, so it stays hidden
    sync();
    button.addEventListener("click", () => {
      choice = CHOICES[(CHOICES.indexOf(choice) + 1) % CHOICES.length];
      apply();
      sync();
      if (status) status.textContent = "Theme: " + NAMES[choice]; // announced on a click, never on load
      try { localStorage.setItem(KEY, choice); } catch (_) { /* not saved: applies to this visit only */ }
    });
  });
})();
