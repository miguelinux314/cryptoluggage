/* Examples with output: clicking a command, or a word typed at the prompt of an open luggage, copies just that
   (without the "$ " of the prompt). The button of the block copies all its commands (see cl_hooks.py, data-copy). Text
   can still be selected and copied the usual way: a click that ends a selection copies nothing. */
(function () {
  var SELECTOR = ".cl-term .cl-cmd, .cl-term .cl-in";

  function textOf(el) {
    var clone = el.cloneNode(true);
    var prompt = clone.querySelector(".cl-ps");
    if (prompt) prompt.remove();
    return clone.textContent.replace(/^\s+|\s+$/g, "");
  }

  function copy(text) {
    if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
    return new Promise(function (resolve, reject) {         // an address that is not "secure" (a file, a plain http host)
      var area = document.createElement("textarea");
      area.value = text; area.style.position = "fixed"; area.style.opacity = "0";
      document.body.appendChild(area); area.select();
      var done = false;
      try { done = document.execCommand("copy"); } catch (e) { /* refused */ }
      document.body.removeChild(area);
      done ? resolve() : reject(new Error("copy refused"));
    });
  }

  var marked = document.querySelectorAll(SELECTOR);
  for (var i = 0; i < marked.length; i++) marked[i].setAttribute("title", "Click to copy");

  document.addEventListener("click", function (event) {
    var el = event.target.closest && event.target.closest(SELECTOR);
    if (!el || String(window.getSelection())) return;
    var text = textOf(el);
    if (!text) return;
    copy(text).then(function () {
      el.classList.add("cl-copied");
      setTimeout(function () { el.classList.remove("cl-copied"); }, 1300);
    }, function () { /* nothing to say: the text is still selectable */ });
  });
})();
