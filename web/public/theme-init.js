// Sets the theme and the motion choice before the first paint so the page never flashes the
// wrong colours or animates for someone who turned motion off.
// Kept as a file (not inline) so a strict Content-Security-Policy still allows it.
(function () {
  function read(key) {
    try {
      return window.localStorage.getItem(key);
    } catch (e) {
      return null;
    }
  }
  var choice = read("gva.theme");
  if (choice !== "light" && choice !== "dark") {
    choice = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }
  document.documentElement.setAttribute("data-theme", choice);
  if (read("gva.motion") === "off") document.documentElement.setAttribute("data-motion", "off");
})();
