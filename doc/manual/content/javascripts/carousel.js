/* GUI pictures that show steps one after another are a horizontal carousel, one picture at a time: a < and a > at its sides, the
   step's title above it, and a dot for every picture below it. On the front page that is all the pictures of a stage (the left
   and right keys work too); in the manual it is each run of two or more pictures with no text between them. Without the script
   the pictures stay in a column. */
(function () {
  var root = document.documentElement;
  var front = !!document.querySelector(".cl-hero");

  function build(pane, shots) {
    if (shots.length < 2) return;
    var track = document.createElement("div");
    track.className = "cl-track";
    shots[0].parentNode.insertBefore(track, shots[0]);
    shots.forEach(function (shot) { track.appendChild(shot); });

    var titles = shots.map(function (shot, i) {
      var caption = shot.querySelector(".cl-shot-title");
      return caption ? caption.textContent.trim() : "Step " + (i + 1);
    });
    var title = document.createElement("div");
    title.className = "cl-step-title";
    var stage = document.createElement("div");
    stage.className = "cl-stage";
    var prev = button("cl-step-arrow cl-step-prev", "\u2039", "Previous step"), next = button("cl-step-arrow cl-step-next", "\u203a", "Next step");
    var dots = document.createElement("div");
    dots.className = "cl-dots";
    var dotButtons = shots.map(function (shot, i) {
      var dot = button("cl-dot", "", (i + 1) + ". " + titles[i]);
      dot.setAttribute("aria-label", "Step " + (i + 1) + " of " + shots.length + ": " + titles[i]);
      dot.addEventListener("click", function () { go(i); });
      dots.appendChild(dot);
      return dot;
    });
    if (front) {                                   // the front page: the arrows stand at the sides of the picture
      track.parentNode.insertBefore(title, track);
      track.parentNode.insertBefore(stage, track);
      stage.appendChild(prev); stage.appendChild(track); stage.appendChild(next);
    } else {                                       // the manual: small arrows flank the caption, the picture has the whole width
      var row = document.createElement("div");
      row.className = "cl-step-row";
      row.appendChild(prev); row.appendChild(title); row.appendChild(next);
      track.parentNode.insertBefore(row, track);
      track.parentNode.insertBefore(stage, track);
      stage.appendChild(track);
    }
    stage.parentNode.insertBefore(dots, stage.nextSibling);
    pane.classList.add("cl-carousel");

    var current = 0;
    function show(i) {
      current = Math.max(0, Math.min(shots.length - 1, i));
      title.textContent = (current + 1) + " / " + shots.length + "   " + titles[current];
      dotButtons.forEach(function (dot, k) { dot.setAttribute("aria-current", k === current ? "step" : "false"); });
      prev.disabled = current === 0;
      next.disabled = current === shots.length - 1;
    }
    function go(i) {
      show(i);
      if (track.clientWidth) track.scrollTo({ left: current * track.clientWidth, behavior: "smooth" });
    }
    prev.addEventListener("click", function () { go(current - 1); });
    next.addEventListener("click", function () { go(current + 1); });
    var timer = null;
    track.addEventListener("scroll", function () {      // the picture was dragged or scrolled to: follow it
      clearTimeout(timer);
      timer = setTimeout(function () { if (track.clientWidth) show(Math.round(track.scrollLeft / track.clientWidth)); }, 80);
    });
    window.addEventListener("resize", function () { if (track.clientWidth) track.scrollLeft = current * track.clientWidth; });
    pane.clCarousel = { go: go, index: function () { return current; } };
    show(0);
  }

  function button(cls, text, title) {
    var b = document.createElement("button");
    b.type = "button"; b.className = cls; b.textContent = text; b.title = title;
    return b;
  }

  if (front) {
    [].forEach.call(document.querySelectorAll(".cl-pane-gui"), function (pane) {
      build(pane, [].slice.call(pane.querySelectorAll("figure.cl-shot")));
    });
  } else {
    // the manual: a run is pictures that follow one another, nothing but blank space between them
    var seen = [];
    [].forEach.call(document.querySelectorAll(".md-content__inner figure.cl-shot"), function (shot) {
      if (seen.indexOf(shot) >= 0) return;
      var run = [shot], next = shot.nextElementSibling;
      while (next && next.matches("figure.cl-shot")) { run.push(next); next = next.nextElementSibling; }
      seen = seen.concat(run);
      if (run.length < 2) return;
      var host = document.createElement("div");
      run[0].parentNode.insertBefore(host, run[0]);
      run.forEach(function (s) { host.appendChild(s); });
      build(host, run);
    });
  }

  document.addEventListener("keydown", function (event) {
    if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
    if (!front) return;
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    var tag = event.target && event.target.tagName;
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
    if (root.getAttribute("data-cl-view") !== "walk" || root.getAttribute("data-cl-mode") !== "gui") return;
    var panes = [].filter.call(document.querySelectorAll(".cl-pane-gui.cl-carousel"), function (p) { return p.offsetParent !== null; });
    if (!panes.length) return;
    var c = panes[0].clCarousel;
    c.go(c.index() + (event.key === "ArrowRight" ? 1 : -1));
    event.preventDefault();
  });
})();
