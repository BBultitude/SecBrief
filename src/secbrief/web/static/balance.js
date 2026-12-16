// Landing page: show as many headlines as fit beside the KEV panel, never more, with no scrolling.
// Without JavaScript the first 8 headlines show (the rest carry `hidden`). Stacked (narrow) layouts
// keep those 8 because the panels do not share a row there.
const DEFAULT_SHOWN = 8;
const MIN_SHOWN = 3;
const wide = matchMedia("(min-width: 62rem)");

function balance() {
  const dash = document.querySelector(".dash");
  const kev = dash && dash.querySelector(".c-red");
  const news = dash && dash.querySelector(".c-blue");
  if (!kev || !news) return;
  const items = [...news.querySelectorAll("article.news-item")];
  if (!wide.matches) {
    items.forEach((el, i) => { el.hidden = i >= DEFAULT_SHOWN; });
    return;
  }
  dash.classList.add("balancing"); // panels take their own height so they can be compared
  items.forEach((el) => { el.hidden = false; });
  let shown = items.length;
  while (shown > MIN_SHOWN && news.offsetHeight > kev.offsetHeight) {
    items[--shown].hidden = true;
  }
  dash.classList.remove("balancing"); // back to equal heights
}

let queued = false;
function schedule() {
  if (queued) return;
  queued = true;
  requestAnimationFrame(() => { queued = false; balance(); });
}

balance();
addEventListener("resize", schedule);
if (document.fonts && document.fonts.ready) document.fonts.ready.then(schedule);
addEventListener("load", schedule);
