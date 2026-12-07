/* Tooltips of the infograms. The parts of an inline diagram carry a <title> (for assistive technology and for no-script);
   here it becomes a styled box that follows the pointer: the text up to the first colon is the heading, the line breaks of the
   source are just wrapping, so they are joined. */
(function () {
  var box = null;

  function prepare() {
    var parts = document.querySelectorAll(".cl-diagram-inline svg title");
    for (var i = 0; i < parts.length; i++) {
      var title = parts[i], holder = title.parentNode;
      var text = (title.textContent || "").replace(/\s+/g, " ").trim();
      if (!text) continue;
      holder.setAttribute("data-tip", text);
      holder.setAttribute("aria-label", text);
      title.parentNode.removeChild(title);                 // the browser's own (plain) tooltip would show as well
    }
  }

  function tipHtml(text) {
    var cut = text.indexOf(": ");
    var head = cut > 0 && cut < 40 ? text.slice(0, cut) : "";
    var body = head ? text.slice(cut + 2) : text;
    var esc = function (s) { return s.replace(/&/g, "&amp;").replace(/</g, "&lt;"); };
    return (head ? "<b>" + esc(head) + "</b>" : "") + "<span>" + esc(body) + "</span>";
  }

  function place(event) {
    if (!box) return;
    var x = event.clientX + 16, y = event.clientY + 18;
    var w = box.offsetWidth, h = box.offsetHeight;
    if (x + w > window.innerWidth - 8) x = Math.max(8, event.clientX - w - 16);
    if (y + h > window.innerHeight - 8) y = Math.max(8, event.clientY - h - 16);
    box.style.left = x + "px";
    box.style.top = y + "px";
  }

  function show(target, event) {
    if (!box) {
      box = document.createElement("div");
      box.id = "cl-tip";
      box.setAttribute("role", "tooltip");
      document.body.appendChild(box);
    }
    box.innerHTML = tipHtml(target.getAttribute("data-tip"));
    box.style.display = "block";
    place(event);
  }

  function hide() { if (box) box.style.display = "none"; }

  function start() {
    prepare();
    document.addEventListener("mouseover", function (event) {
      var target = event.target.closest && event.target.closest("[data-tip]");
      if (target) show(target, event); else hide();
    });
    document.addEventListener("mousemove", place);
    document.addEventListener("scroll", hide, true);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start); else start();
  if (window.document$ && window.document$.subscribe) window.document$.subscribe(prepare);   // Material's instant navigation
})();
