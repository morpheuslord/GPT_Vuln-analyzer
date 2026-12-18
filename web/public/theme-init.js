// Sets the theme before the first paint so the page never flashes the wrong colours.
// Kept as a file (not inline) so a strict Content-Security-Policy still allows it.
(function () {
  var choice = "system";
  try {
    choice = window.localStorage.getItem("gva.theme") || "system";
  } catch (e) {
    choice = "system";
  }
  if (choice !== "light" && choice !== "dark") {
    choice = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  document.documentElement.setAttribute("data-theme", choice);
})();
