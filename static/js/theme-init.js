// Sets the theme and presentation mode before the first paint, so the page never flashes.
// A classic script in <head>: modules run too late. core/theme.js handles every later change.
(function () {
  function saved(key) {
    try {
      return localStorage.getItem(key);
    } catch (e) {
      return null; // storage is blocked: use the system preference
    }
  }
  var root = document.documentElement;
  var theme = saved("theme");
  if (theme === "light" || (theme !== "dark" && window.matchMedia("(prefers-color-scheme: light)").matches)) {
    root.setAttribute("data-theme", "light");
  }
  if (saved("present") === "on") root.setAttribute("data-present", "");
})();
