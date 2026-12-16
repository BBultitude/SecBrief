// A scrollable table is a focusable "region" only while it actually overflows, so keyboard users are
// not given an extra tab stop for a table that fits. Without JavaScript every region stays focusable.
const wraps = [...document.querySelectorAll('.table-wrap[role="region"]')];
function fit(wrap) {
  const overflows = wrap.scrollWidth > wrap.clientWidth + 1;
  if (overflows) {
    wrap.setAttribute("tabindex", "0");
    wrap.setAttribute("role", "region");
  } else {
    wrap.removeAttribute("tabindex");
    wrap.removeAttribute("role");
  }
}
if (typeof ResizeObserver === "function") {
  const ro = new ResizeObserver((entries) => entries.forEach((e) => fit(e.target)));
  wraps.forEach((w) => ro.observe(w));
} else {
  wraps.forEach(fit);
}
