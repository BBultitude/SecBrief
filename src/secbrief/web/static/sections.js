// Announce loading and failure of lazily loaded page sections (htmx), so a failed section is not a
// silent "Loading..." forever. Text only; no markup is built from any response.
const status = document.getElementById("section-status");
const label = (el) => (el && el.dataset && el.dataset.label) || "this section";

function say(text, isError) {
  if (!status) return;
  status.textContent = text;
  status.classList.toggle("error", Boolean(isError));
}

function failed(event) {
  const el = event.detail && event.detail.elt;
  if (!el || !el.dataset || !el.dataset.label) return;
  const msg = `Could not load the ${label(el)}. Reload the page, or use the link in that section to load without waiting.`;
  say(msg, true);
  const loading = el.querySelector(".load-text");
  if (loading) loading.textContent = msg; // the placeholder stops saying "Loading"; its link stays
  el.setAttribute("aria-busy", "false");
}

let requested = false; // only announce sections loaded by a request, not ones rendered with the page
document.body.addEventListener("htmx:beforeRequest", () => { requested = true; });
document.body.addEventListener("htmx:responseError", failed);
document.body.addEventListener("htmx:sendError", failed);
document.body.addEventListener("htmx:timeout", failed);
// htmx fires this on the new content (the replaced element is gone and its own events go nowhere).
document.body.addEventListener("htmx:load", (event) => {
  const el = event.detail && event.detail.elt;
  if (requested && el && el.dataset && el.dataset.label && !el.hasAttribute("hx-get")) {
    say(`Loaded the ${label(el)}.`, false);
  }
});
