/* Front page: pressing 0, 1, 2, ... shows that stage of the demo (the n-th tab). */
document.addEventListener("keydown", function (event) {
  if (event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
  if (!/^[0-9]$/.test(event.key)) return;
  var target = event.target;
  if (target && (target.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName))) return;
  if (!document.querySelector(".cl-hero")) return;                 // only the front page
  var labels = document.querySelectorAll(".md-content__inner > .tabbed-set > .tabbed-labels > label");
  var label = labels[parseInt(event.key, 10)];
  if (label) {
    label.click();
    event.preventDefault();
  }
});
