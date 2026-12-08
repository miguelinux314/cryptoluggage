/* Front page: CLI | GUI. The words "CLI" and "GUI" of the first bullet, and the pair of buttons at the top of each
   stage, all set one mode for the whole demo (html[data-cl-mode], read by extra.css); the choice is kept for the next
   visit. Without a script the page stays on the CLI. */
(function () {
  var KEY = "cl-front-mode";
  var root = document.documentElement;

  function show(mode) {
    root.setAttribute("data-cl-mode", mode);
    var buttons = document.querySelectorAll("[data-cl-mode]");
    for (var i = 0; i < buttons.length; i++) {
      if (buttons[i] !== root) buttons[i].setAttribute("aria-pressed", buttons[i].getAttribute("data-cl-mode") === mode ? "true" : "false");
    }
  }

  // One zoom for every picture of the GUI on the front page, so that the GUI's text is equally big in all of them, chosen so
  // that the tallest first picture (889 px at full size) fits the scrolling column with its sentence above it.
  function zoom() {
    if (!document.querySelector(".cl-hero")) return;
    var k = Math.max(0.4, Math.min(1, (window.innerHeight - 356) / 889));
    root.style.setProperty("--cl-zoom", k.toFixed(3));
  }
  zoom();
  window.addEventListener("resize", zoom);

  // The CLI | GUI pair of a page lives in the title bar, centred over the main column (the pair in the page itself is the
  // fallback for narrow screens, where the side menu is gone and the bar is crowded; extra.css shows one or the other).
  var inPage = document.querySelector(".md-content .cl-switch");
  var header = document.querySelector(".md-header");
  if (inPage && header) {
    var bar = inPage.cloneNode(true);
    bar.classList.add("cl-header-switch");
    header.appendChild(bar);
    var centre = function () {
      var column = document.querySelector(".md-content__inner");
      if (!column) return;
      var box = column.getBoundingClientRect();
      bar.style.setProperty("--cl-switch-x", (box.left + box.width / 2).toFixed(0) + "px");
    };
    centre();
    window.addEventListener("resize", centre);
    window.addEventListener("load", centre);
  }

  // The reference sections ("Command group ...") are about the command line: they are marked here so that the GUI view of a
  // manual page leaves them out, with their entries in the table of contents (extra.css hides what is marked).
  if (inPage && !document.querySelector(".cl-hero")) {
    [].forEach.call(document.querySelectorAll(".md-content__inner h2"), function (h2) {
      if (h2.closest(".cl-pane") || h2.textContent.trim().indexOf("Command group") !== 0) return;
      var mark = h2;
      while (mark && !(mark !== h2 && /^H[12]$/.test(mark.tagName))) {
        mark.classList.add("cl-cli-only");
        mark = mark.nextElementSibling;
      }
      var entry = h2.id && document.querySelector('.md-sidebar--secondary a.md-nav__link[href="#' + h2.id + '"]');
      if (entry && entry.closest("li")) entry.closest("li").classList.add("cl-cli-only");
    });
  }

  var saved = null;
  try { saved = window.localStorage.getItem(KEY); } catch (e) { /* private window: no memory */ }
  show(saved === "gui" ? "gui" : "cli");

  // The right column: nothing, the walkthrough or the anatomy of a luggage. #walkthrough and #anatomy in the address open those
  // directly (so do the links of the walkthrough's own tabs, #__tabbed_...); pressing the button of the view that is shown closes it.
  var VIEWS = { walk: "walkthrough", anatomy: "anatomy" };
  function fromHash() {
    if (location.hash === "#anatomy") return "anatomy";
    if (location.hash === "#walkthrough" || location.hash.indexOf("#__tabbed") === 0) return "walk";
    return "none";
  }
  function view(name) {
    root.setAttribute("data-cl-view", name);
    var buttons = document.querySelectorAll("a[data-cl-view]");
    for (var i = 0; i < buttons.length; i++) buttons[i].setAttribute("aria-pressed", buttons[i].getAttribute("data-cl-view") === name ? "true" : "false");
    if (name !== "none" && location.hash.indexOf("#__tabbed") === 0) return;      // the tab's own address stays
    try { history.replaceState(null, "", name === "none" ? location.pathname + location.search : "#" + VIEWS[name]); } catch (e) { /* no history */ }
  }
  view(fromHash());
  window.addEventListener("hashchange", function () { view(fromHash()); });

  document.addEventListener("click", function (event) {
    var pick = event.target.closest && event.target.closest("a[data-cl-view]");
    if (pick) {
      event.preventDefault();
      var name = pick.getAttribute("data-cl-view");
      view(root.getAttribute("data-cl-view") === name ? "none" : name);
      return;
    }
    var button = event.target.closest && event.target.closest("a[data-cl-mode]");
    if (!button) return;
    event.preventDefault();
    var mode = button.getAttribute("data-cl-mode") === "gui" ? "gui" : "cli";
    show(mode);
    if (document.querySelector(".cl-hero")) view("walk");      // the front page's demo opens; other pages stay as they are
    try { window.localStorage.setItem(KEY, mode); } catch (e) { /* not kept */ }
  });
})();
