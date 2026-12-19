(function () {
  try {
    var saved = localStorage.getItem("novaproxy-theme");
    var isLight = saved === "light";
    document.documentElement.classList.toggle("dark", !isLight);
    if (
      window.NovaAndroidTheme &&
      typeof window.NovaAndroidTheme.setLightTheme === "function"
    ) {
      window.NovaAndroidTheme.setLightTheme(isLight);
    }
  } catch (_e) {
    // Ignore storage access failures during early boot
  }
})();
