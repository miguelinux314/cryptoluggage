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

  var saved = null;
  try { saved = window.localStorage.getItem(KEY); } catch (e) { /* private window: no memory */ }
  show(saved === "gui" ? "gui" : "cli");

  document.addEventListener("click", function (event) {
    var button = event.target.closest && event.target.closest("a[data-cl-mode]");
    if (!button) return;
    event.preventDefault();
    var mode = button.getAttribute("data-cl-mode") === "gui" ? "gui" : "cli";
    show(mode);
    try { window.localStorage.setItem(KEY, mode); } catch (e) { /* not kept */ }
  });
})();
