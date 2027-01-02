(function () {
  try {
    var saved = localStorage.getItem("novaproxy-theme");
    var isDark = saved === "dark";
    document.documentElement.classList.toggle("dark", isDark);
    document.documentElement.style.colorScheme = isDark ? "dark" : "light";

    var ua = typeof navigator !== "undefined" && navigator.userAgent ? navigator.userAgent : "";
    var isMobile =
      Boolean(window.NovaAndroidTheme) ||
      /Android|iPhone|iPad|iPod/i.test(ua) ||
      (typeof navigator !== "undefined" &&
        navigator.platform === "MacIntel" &&
        (navigator.maxTouchPoints || 0) > 1);

    var savedUiTheme = localStorage.getItem("novaproxy-ui-theme");
    var validUiThemes = {
      "translucent-mist": true,
      "architectural-sketch": true,
      "soft-sketch": true,
      "classic-modern": true,
      "moonlit-sketch": true,
      "v10-clean": true,
      "celestial-atlas": true,
      "jade-landscape": true,
    };
    var mobileOnlyUiThemes = {
      "translucent-mist": true,
    };
    var defaultUiTheme = isMobile ? "translucent-mist" : "architectural-sketch";
    var allowed =
      savedUiTheme &&
      validUiThemes[savedUiTheme] === true &&
      (isMobile || mobileOnlyUiThemes[savedUiTheme] !== true);
    document.documentElement.dataset.uiTheme = allowed ? savedUiTheme : defaultUiTheme;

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
