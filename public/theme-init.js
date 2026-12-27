(function () {
  try {
    var saved = localStorage.getItem("novaproxy-theme");
    var isDark = saved === "dark";
    document.documentElement.classList.toggle("dark", isDark);
    document.documentElement.style.colorScheme = isDark ? "dark" : "light";

    var savedUiTheme = localStorage.getItem("novaproxy-ui-theme");
    var validUiThemes = {
      "architectural-sketch": true,
      "soft-sketch": true,
      "classic-modern": true,
      "moonlit-sketch": true,
      "v10-clean": true,
      "celestial-atlas": true,
      "jade-landscape": true,
    };
    document.documentElement.dataset.uiTheme =
      savedUiTheme && validUiThemes[savedUiTheme] === true
        ? savedUiTheme
        : "architectural-sketch";

    if (
      window.NovaAndroidTheme &&
      typeof window.NovaAndroidTheme.setLightTheme === "function"
    ) {
      window.NovaAndroidTheme.setLightTheme(!isDark);
    }
  } catch (_e) {
    // Ignore storage access failures during early boot
  }
})();
