(function () {
  "use strict";

  function applyTheme(theme) {
    var normalized = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", normalized);
    document.cookie = "tv_theme=" + normalized + "; path=/; max-age=31536000; SameSite=Lax";
    document.querySelectorAll(".js-theme-toggle").forEach(function (btn) {
      btn.textContent = normalized === "dark" ? "Light Mode" : "Dark Mode";
    });
  }

  var initial = document.documentElement.getAttribute("data-theme") || "light";
  applyTheme(initial);

  document.addEventListener("click", function (e) {
    var btn = e.target.closest(".js-theme-toggle");
    if (!btn) return;
    var current = document.documentElement.getAttribute("data-theme") || "light";
    applyTheme(current === "dark" ? "light" : "dark");
  });
})();
