// pnpm build, then NODE_PATH=<tools>/node_modules CHROMIUM=<path> node scripts/test-browser.cjs
// Pass "bench" for 1024 connections (one warm-up and nine samples), or a
// regular expression such as "v10-clean light 768 loaded" for a matrix subset.
// "expectations" verifies opt-in routing checks in the Rules page only.
// "subscriptions" verifies manual refresh review, cancellation and stale revision rejection.
// "runtime" exercises live rule and connection transitions in eight desktop/mobile contexts.
// No filter runs the full matrix plus a separate "narrow" long-label stress pass.
// "previews <directory> [filename-regexp]" captures the illustrated desktop/mobile review set.
// For just the Jade Ink Scroll review set, use previews <directory> '^jade-'.
// Set DIST to compare an earlier production build with exactly the same fixture.
// Uses an external playwright-core and an installed Chromium with Chinese fonts. No Tauri process required.
const { chromium } = require("playwright-core");
const { mkdir, readFile } = require("node:fs/promises");
const path = require("node:path");
const dist = path.resolve(process.env.DIST || path.join(__dirname, "../dist"));
const skins = [
  "translucent-mist", "architectural-sketch", "soft-sketch", "classic-modern", "moonlit-sketch", "v10-clean",
  "celestial-atlas", "jade-landscape",
];
const mobileOnlySkins = [
  "translucent-mist",
];
const covers = [
  "translucent-mist/heroes/cover.webp",
  "architectural-sketch/cover.webp",
  "moonlit-sketch/heroes/A08.webp",
  "celestial-atlas/heroes/cover.webp",
  "jade-landscape/heroes/cover.webp",
];
const widths = [
  [360, 800],
  [390, 844],
  [768, 1024],
  [1280, 800],
  [1440, 900],
];
const cases = ["empty", "loaded", "long", "failure"];

function mock({ skin, theme, state, preview, narrow, mobileOs }) {
  if (mobileOs) {
    window.NovaAndroidTheme = { setLightTheme() {} };
  }
  localStorage.setItem("novaproxy-ui-theme", skin);
  localStorage.setItem("novaproxy-theme", theme);
  const empty = state === "empty",
    busy = state === "loaded",
    long = state === "long";
  const label = narrow ? "北京至法兰克福直连与中转线路".repeat(24) + "· IPv6" :
    long ? "中文节点" + "EXTRA-LONG".repeat(24) + "很长的测试名称".repeat(10) : "测试";
  const server = long ? "2001:0db8:1234:0000:0000:0000:0abc:0def" : "demo.example.org";
  const rows = (n, fn) => Array.from({ length: empty ? 0 : busy ? n : 3 }, (_, i) => fn(i));
  const cities = ["东京", "香港", "新加坡", "首尔", "伦敦", "法兰克福", "悉尼", "洛杉矶"];
  const protocols = ["vless", "trojan", "shadowsocks", "vmess", "hysteria2", "tuic", "vless", "trojan"];
  const nodes = Array.from({ length: empty ? 0 : busy ? 512 : preview ? cities.length : 3 }, (_, i) => ({
    id: "n" + i,
    name: preview ? cities[i] + " · " + String(i + 1).padStart(2, "0") : label + i,
    server: preview ? "relay" + (i + 1) + ".example.org" : server,
    port: 443,
    protocol: preview ? protocols[i] : "trojan",
    subscription_id: "s" + (i % (preview ? 3 : 6)),
    latency: preview ? [32, 18, 51, 46, 189, 163, 122, 141][i] : i + 1,
    sort_order: i,
    settings: { kind: preview ? protocols[i] : "trojan", password: "demo" },
  }));
  const subscriptions = rows(6, (i) => ({
    id: "s" + i,
    name: preview ? ["星港专线", "远洋航线", "环太平洋"][i] : label + i,
    sort_order: i,
    enabled: true,
    url: "https://example.org/" + (long ? "path/".repeat(40) : "") + i,
    update_interval_mins: 60,
    updated_at: preview ? Math.floor(Date.now() / 1000) - 1200 : 1732011000,
  }));
  const connections = rows(1024, (i) => ({
    id: "c" + i,
    metadata: {
      host: label + i + ".example.org",
      network: i % 2 ? "udp" : "tcp",
      type: "HTTP",
      sourceIP: "127.0.0.1",
      sourcePort: "1234",
      destinationIP: server,
      destinationPort: "443",
      process: label,
    },
    start: new Date(1723100000000 + i * 1000).toISOString(),
    chains: ["n" + (i % nodes.length)],
    rule: "Domain",
    upload: i,
    download: i * 2,
  }));
  const settings = {
    rule_simulator_enabled: state === "expectations",
    mixed_port: 7890,
    clash_api_port: 9090,
    routing_mode: "rule",
    language: "zh-CN",
    theme,
    ui_theme: skin,
    active_node_id: empty ? null : "n0",
    log_level: "info",
    allow_lan_username: "",
    allow_lan_password: "",
    android_per_app_mode: "all",
    android_per_app_packages: [],
    failover_failure_threshold: 3,
  };
  const expectations = state === "expectations" ? [
    { id: "m", target: "192.168.1.10", port: null, proto: null, expected_action: "direct",
      expected_target_group: null, note: "内网" },
    { id: "u", target: "static.example", port: null, proto: null, expected_action: "block",
      expected_target_group: null, note: "note".repeat(48) },
  ] : [];
  const rules = rows(16, (i) => ({
    id: "r" + i,
    enabled: i !== 2, // Inactive rules still need readable labels and controls.
    rule_type: "domain",
    pattern: preview ? ["docs", "mail", "static"][i] + ".example.org" : label + i + ".org",
    sort_order: i,
    action: { type: "proxy" },
  }));
  const totals = { proxy_up: 0, proxy_down: 0, direct_up: 0, direct_down: 0 };
  const fixtures = {
    "plugin:window|is_visible": true,
    get_platform_info: mobileOs
      ? {
          os: "android",
          arch: "aarch64",
          is_mobile: true,
          supports_autostart: false,
          supports_system_proxy: false,
          supports_tun: true,
          supports_core_update: false,
        }
      : {
          os: "linux",
          arch: "x86_64",
          is_mobile: false,
          supports_autostart: true,
          supports_system_proxy: true,
          supports_tun: true,
          supports_core_update: true,
        },
    get_android_vpn_status: mobileOs
      ? { prepared: true, running: !empty, root_mode: false }
      : null,
    get_app_settings: settings,
    get_app_version: "0.2.36",
    list_nodes: nodes,
    list_subscriptions: subscriptions,
    core_status: {
      lifecycle: { state: empty ? "stopped" : "running" },
      supports_clash_api: !empty,
      active_core: empty ? null : "sing-box",
      pid: empty ? null : 42,
      instance_id: empty ? null : 1,
      actual_mixed_port: 7890,
      actual_clash_api_port: 9090,
      started_at: 1723100000,
      runtime_active_node_id: settings.active_node_id,
    },
    get_core_traffic: { up: 200, down: 300 },
    get_traffic_stats: { days: [], month_totals: totals, all_time_totals: totals },
    get_routing_settings: { mode: "rule", scene_groups: [], custom_rules: rules, default_outbound: "proxy" },
    get_dns_settings: {
      enabled: true,
      fake_ip: true,
      fake_ip_range: "198.18.0.0/15",
      domestic_dns: ["223.5.5.5"],
      remote_dns: ["1.1.1.1"],
      fallback_dns: [],
      strategy: "prefer_ipv4",
    },
    get_core_connections: { connections, uploadTotal: 1024, downloadTotal: 2048 },
    list_routing_rules: rules,
    core_logs: rows(512, (i) => ({
      seq: i + 1,
      source: "sing-box",
      core: "sing-box",
      stream: "stdout",
      level: "info",
      timestamp: 1723100000000 + i,
      message: label + i,
    })),
    get_telemetry_summary: {
      recent_starts: [],
      recent_crashes: [],
      recent_frontend_errors: [],
      latency_by_protocol: [],
      insights: [],
      total_log_bytes: 0,
    },
    get_sysproxy_status: { enabled: false },
    get_service_status: {},
    get_core_versions: [],
    get_log_files: [],
    get_components_health: { cores: [], missing_components: [], wintun: {}, all_ready: true },
    get_url_scheme_status: {},
    get_helper_service_info: { supported: false },
    check_wintun_status: {},
    list_groups: [],
    get_default_scene_groups: [],
    take_pending_deep_links: [],
    get_autostart_status: false,
  };
  if (preview && !empty) {
    settings.system_proxy = true;
    const running = state === "connected";
    fixtures.get_sysproxy_status.enabled = running;
    fixtures.get_traffic_stats.month_totals = { ...totals, proxy_down: 8421803072, proxy_up: 730144440 };
    Object.assign(fixtures.core_status, {
      lifecycle: { state: running ? "running" : state === "busy" ? "starting" : "stopped" },
      supports_clash_api: running,
      active_core: running ? "sing-box" : null,
      pid: running ? 4276 : null,
      instance_id: running ? 1 : null,
      started_at: running ? Math.floor(Date.now() / 1000) - 4742 : null,
    });
  }
  window.calls = {};
  const callbacks = new Map();
  const events = new Map();
  // The app store and mounted Dashboard both subscribe to core://status.
  window.fire = (event, payload) => {
    for (const [id, key] of events) if (key === event) callbacks.get(id)?.({ event, id, payload });
  };
  if (state === "runtime") {
    const running = { ...fixtures.core_status };
    window.runtime = {
      pending: new Map(),
      status(instance, phase = "complete") {
        fixtures.core_status = {
          ...running,
          lifecycle: { state: instance ? "running" : "stopped" },
          instance_id: instance,
          pid: instance ? running.pid : null,
          active_core: instance ? running.active_core : null,
          supports_clash_api: !!instance,
          ruleset_phase: instance ? phase : null,
          ruleset_requires_restart: phase === "refilled_pending_restart",
          ruleset_degraded_items: phase === "complete" ? [] : ["ads", "cn-domain"],
        };
        window.fire("core://status", fixtures.core_status);
        return fixtures.core_status;
      },
      finish(instance, host) {
        const { resolve, reject } = this.pending.get(instance);
        this.pending.delete(instance);
        if (host === "failure") return reject("读取连接列表失败，内核返回 HTTP 503");
        const row = connections[0];
        resolve({
          ...fixtures.get_core_connections,
          connections: host ? [{ ...row, metadata: { ...row.metadata, host } }] : [],
        });
      },
    };
    window.runtime.status(1);
  }
  window.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener() {} };
  window.__TAURI_INTERNALS__ = {
    metadata: { currentWindow: { label: "main" }, currentWebview: { label: "main" } },
    transformCallback(cb) {
      const key = callbacks.size + 1;
      callbacks.set(key, cb);
      return key;
    },
    unregisterCallback() {},
    async invoke(name, args) {
      window.calls[name] = (window.calls[name] || 0) + 1;
      if (name === "plugin:event|listen") {
        events.set(args.handler, args.event);
        return args.handler;
      }
      if (name === "plugin:event|unlisten") return events.delete(args.eventId);
      if (state === "expectations") {
        if (name === "list_routing_expectations") return expectations;
        if (name === "add_routing_expectation") {
          const input = args.input;
          if (input.id || input.target !== "corp.example" || input.port !== 443 || input.proto !== "tcp" ||
              input.expected_action !== "proxy" || input.expected_target_group !== "工作" || input.note !== "办公服务")
            throw Error("incorrect expectation");
          expectations.push({ ...input, id: "c" });
          return expectations;
        }
        if (name === "remove_routing_expectation") {
          if (args.id !== "c") throw Error("wrong deletion");
          return expectations.filter((item) => item.id !== args.id);
        }
        if (name === "check_routing_expectations") {
          const results = {
            m: ["matched", "direct", "private_direct", "matched"],
            c: ["changed", "proxy", "custom_rule", "group_changed"],
            u: ["indeterminate", null, "custom_rule_ruleset", "external_ruleset"],
          };
          return expectations.map((expectation) => {
            const [verdict, actual_action, actual_source, reason] = results[expectation.id];
            return { id: expectation.id, expectation, verdict, actual_action, actual_source,
              actual_group: expectation.id === "c" ? "备用" : null, reason, offline_only: true };
          });
        }
      }
      if (state === "subscriptions") {
        const n = window.calls.preview_subscription_refresh;
        if (name === "preview_subscription_refresh") {
          if (args.id !== "s0") throw Error("unexpected subscription");
          const high = n !== 1;
          return {
            ticket: "ticket-" + n,
            preview: {
              source_revision: "revision-" + n, high_impact: high,
              added_count: 1, removed_count: high ? 4 : 0, updated_count: 2, unchanged_count: 6,
              active_node_removed: high, active_node_name: high ? "原线路" : null,
              replacement_node_name: high ? "替代线路" : null,
              affected_policy_groups: high ? ["自动选择", "策略组" + "long-policy".repeat(10)] : [],
              affected_relay_chains: high ? 3 : 0,
            },
          };
        }
        if (name === "discard_subscription_refresh") {
          if (args.ticket !== "ticket-2") console.error("wrong cancelled ticket");
          return true;
        }
        if (name === "apply_subscription_refresh") {
          if (args.ticket !== "ticket-" + n || args.sourceRevision !== "revision-" + n)
            throw Error("wrong refresh revision");
          if (n === 4) throw "订阅或关联设置已更改，请重新预览";
          return { nodes, groups: [], warnings: [], format: "plain_links" };
        }
      }
      if (state === "runtime" && name === "core_restart") {
        return new Promise((resolve) => {
          window.runtime.restarted = () => resolve(window.runtime.status(2));
        });
      }
      if (state === "runtime" && name === "get_core_connections") {
        // Resolve each read from the test, including a late answer from a superseded instance.
        return new Promise((resolve, reject) => {
          const key = args.expectedInstanceId;
          if (window.runtime.pending.has(key)) {
            console.error("overlapping IPC reads");
            return reject("重复请求");
          }
          window.runtime.pending.set(key, { resolve, reject });
        });
      }
      if (name === "patch_app_settings") return Object.assign(settings, args.patch);
      if (
        state === "failure" &&
        [
          "list_nodes",
          "list_subscriptions",
          "get_routing_settings",
          "get_core_connections",
          "core_logs",
          "get_core_versions",
        ].includes(name)
      )
        throw "临时读取失败，请重试";
      if (name === "get_core_connections") window.feedStarted = performance.now();
      if (preview && name === "get_core_traffic") {
        const i = window.calls[name];
        return {
          down: Math.round((2.9 + 1.3 * Math.sin(i / 3) + Math.sin(i / 1.2)) * 1048576),
          up: Math.round((0.7 + 0.45 * Math.cos(i / 2)) * 1048576),
        };
      }
      return fixtures[name] ?? null;
    },
  };
}
const cache = new Map();
async function serve(route) {
  const url = new URL(route.request().url());
  if (url.origin !== "http://localhost") return route.abort();
  const file = path.resolve(dist, "." + url.pathname);
  if (!file.startsWith(dist + path.sep)) return route.abort();
  const ext = path.extname(file).slice(1);
  if (!cache.has(file)) cache.set(file, readFile(file).catch(() => null));
  const body = await cache.get(file);
  if (!body) return route.fulfill({ status: 404 });
  return route.fulfill({
    body,
    contentType: {
      html: "text/html",
      js: "text/javascript",
      css: "text/css",
      svg: "image/svg+xml",
      webp: "image/webp",
      png: "image/png",
      woff2: "font/woff2",
    }[ext],
  });
}
async function open(browser, options) {
  const { width, height } = options;
  const page = await browser.newPage({
    viewport: { width, height },
    locale: "zh-CN",
    reducedMotion: "reduce",
  });
  page.on("pageerror", (e) => options.errors.push("error " + e.message));
  page.on("response", (r) => {
    if (r.request().resourceType() === "image" && !r.ok()) options.errors.push("image " + r.status() + " " + r.url());
  });
  page.on("requestfailed", (r) => {
    if (r.resourceType() === "image" && !page.isClosed() && r.failure()?.errorText !== "net::ERR_ABORTED")
      options.errors.push("image " + r.url());
  });
  page.on("console", (e) => {
    if (["warning", "error"].includes(e.type())) options.errors.push(e.type() + " " + e.text().slice(0, 200));
  });
  await page.route("**/*", serve);
  if ((options.preview && options.state === "connected") || options.state === "runtime") await page.clock.install();
  await page.addInitScript(mock, options);
  await page.goto("http://localhost/index.html");
  await page.waitForSelector("main button:visible");
  return page;
}
// Wait for a stable frame and actual image decoding, including lazy images in a scrolled picker.
async function ready() {
  await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
  await document.fonts.ready;
  await Promise.all([...document.images].filter((img) => img.checkVisibility()).map(async (img) => {
    img.loading = "eager";
    try {
      await img.decode();
    } catch {
      if (img.isConnected) throw Error("Undecodable image: " + (img.currentSrc || img.src));
    }
  }));
}

// WCAG relative luminance for text tokens on their solid surfaces. Illustrated backdrops
// and overlays still need visual review in the captured application.
function palette() {
  const probe = document.body.appendChild(document.createElement("span"));
  const luminance = (token) => {
    const value = getComputedStyle(document.documentElement).getPropertyValue("--" + token).trim();
    const color = CSS.supports("color", value) ? value : "hsl(" + value + ")";
    if (!CSS.supports("color", color)) throw Error("Missing or invalid token: " + token);
    probe.style.color = color;
    const channels = getComputedStyle(probe).color.match(/\d+/g).map((n) => n / 255);
    if (channels.length !== 3) throw Error("Non-opaque token: " + token);
    const [r, g, b] = channels.map((c) => c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  try {
    return [
      ["foreground", "background"], ["card-foreground", "card"], ["muted-foreground", "card"],
      ["primary-foreground", "primary"], ["ink-hb", "paper"], ["status", "paper"],
      ["sketch-green-ink", "paper"], ["accent-blue", "paper"],
    ].map(([text, surface]) => {
      const a = luminance(text), b = luminance(surface);
      return { text, surface, ratio: (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05) };
    });
  } finally {
    probe.remove();
  }
}
// Measure actual label colors on their stacked CSS surfaces, including inherited
// alpha, control opacity and placeholders. Raster artwork still needs human review.
async function textContrast() {
  // Reduced motion still fades the dialog backdrop and controls in.
  await Promise.allSettled(document.getAnimations()
    .filter((animation) => animation instanceof CSSTransition && animation.playState === "running")
    .map((animation) => animation.finished));
  const ctx = document.createElement("canvas").getContext("2d", { willReadFrequently: true });
  const colors = new Map(), layers = new Map();
  function rgba(css) {
    if (!colors.has(css)) {
      // Have Chromium resolve color-mix(), oklch(), and sRGB to a common space.
      ctx.clearRect(0, 0, 1, 1);
      ctx.fillStyle = css;
      ctx.fillRect(0, 0, 1, 1);
      const [r, g, b, a] = ctx.getImageData(0, 0, 1, 1).data;
      colors.set(css, [r, g, b, a / 255]);
    }
    return colors.get(css);
  }
  // Premultiplied source over a straight-alpha background, with CSS group opacity.
  function paint(top, bottom, opacity) {
    const behind = (1 - top[3]) * bottom[3];
    return [
      opacity * (top[0] + behind * bottom[0]),
      opacity * (top[1] + behind * bottom[1]),
      opacity * (top[2] + behind * bottom[2]),
      opacity * (top[3] + behind),
    ];
  }
  const luminance = (color) => {
    const [r, g, b] = color.map((c) => c / 255).map((c) => c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const failures = new Map(), clear = [0, 0, 0, 0];
  let checked = 0, lowest = Infinity;
  const scope = document.querySelector("dialog[open]") || document.body;
  for (const el of scope.querySelectorAll("*")) {
    // SVG drawings have their own fill and masks, unrelated to HTML text color.
    if (el instanceof SVGElement) continue;
    const control = el.matches("input,textarea,select");
    if (!control && ![...el.childNodes].some((n) => n.nodeType === Node.TEXT_NODE && n.data.trim())) continue;
    if (!el.checkVisibility({ opacityProperty: true, visibilityProperty: true }) ||
        el.closest(".sr-only") || el.getBoundingClientRect().width <= 1) continue;
    const placeholder = control && el.matches(":placeholder-shown") && el.placeholder;
    if (control && !placeholder && (!el.value || el.matches('[type="checkbox"],[type="radio"],[type="range"]'))) continue;
    const style = getComputedStyle(el, placeholder ? "::placeholder" : null);
    let text = paint(clear, rgba(style.color), placeholder ? Number(style.opacity) : 1), surface = clear;
    for (let ancestor = el; ancestor; ancestor = ancestor.parentElement) {
      if (!layers.has(ancestor)) {
        const s = getComputedStyle(ancestor);
        layers.set(ancestor, { background: rgba(s.backgroundColor), opacity: Number(s.opacity) });
      }
      const { background, opacity } = layers.get(ancestor);
      text = paint(text, background, opacity);
      surface = paint(surface, background, opacity);
    }
    const a = luminance(text), b = luminance(surface);
    const ratio = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
    lowest = Math.min(lowest, ratio);
    checked++;
    if (ratio < 4.5 && !failures.has(el.className)) {
      const label = placeholder || el.textContent || el.tagName;
      failures.set(el.className, [ratio.toFixed(2), label.trim().slice(0, 20),
        String(el.className || el.parentElement.className).slice(0, 110)]);
    }
  }
  return { checked, lowest, failures: [...failures.values()] };
}
async function expectations(browser) {
  const summary = { contexts: 0, checks: 0, labels: 0, lowestContrast: Infinity };
  for (const [skin, sizes, mobileOs] of [
    ["architectural-sketch", [[320, 700], [1440, 900]], false],
    ["jade-landscape", [[320, 700], [1440, 900]], false],
    ["translucent-mist", [[320, 700]], true],
  ])
    for (const theme of ["light", "dark"])
      for (const [width, height] of sizes)
        for (const enabled of [false, true]) {
          const errors = [], state = enabled ? "expectations" : "simulator-off";
          const page = await open(browser, { width, height, skin, theme, state, mobileOs, errors });
          page.setDefaultTimeout(10000);
          const main = page.locator("main");
          const button = (name) => main.getByRole("button", { name, exact: true });
          const disclosure = button("分流预期");
          const assert = (ok, msg) => { if (!ok) throw Error(msg); };
          let step = "initial";
          async function check(label) {
            step = label;
            await page.evaluate(ready);
            const layout = await page.evaluate(() => ({
              skin: document.documentElement.dataset.uiTheme, dark: document.documentElement.classList.contains("dark"),
              overflow: [...document.querySelectorAll("html,body,main,main section,main section :is(fieldset,li,button,p)")]
                .some((el) => el.scrollWidth > el.clientWidth),
              failed: document.querySelector("main").innerText.includes("界面渲染出现异常"),
            }));
            assert(layout.skin === skin && layout.dark === (theme === "dark") && !layout.overflow && !layout.failed,
              JSON.stringify(layout));
            const { checked, lowest, failures } = await page.evaluate(textContrast);
            assert(checked && !failures.length, "Label contrast: " + JSON.stringify(failures));
            assert(!errors.length, errors.join(", "));
            summary.labels += checked;
            summary.lowestContrast = Math.min(summary.lowestContrast, lowest);
            summary.checks++;
          }
          try {
            await page.keyboard.press("Control+4");
            await main.getByText("内置分流集", { exact: true }).waitFor();
            await check(enabled ? "collapsed" : "off");
            const simulator = main.getByRole("heading", { name: /分流规则模拟器/ });
            assert(await simulator.count() === Number(enabled) && await disclosure.count() === Number(enabled),
              "incorrect simulator gate");
            assert(!await page.evaluate(() => window.calls.list_routing_expectations || window.calls.check_routing_expectations),
              "implicit expectation lookup");
            if (enabled) {
              await disclosure.click();
              await button("添加预期").click();
              const form = main.locator("form").filter({ has: page.locator('input[name="target"]') });
              await form.getByLabel("域名或 IP 地址").fill("corp.example");
              await form.getByLabel("预期动作").selectOption("proxy");
              await form.getByLabel(/策略组或场景标签/).fill("工作");
              await form.getByLabel(/端口/).fill("443");
              await form.getByLabel("传输协议").selectOption("tcp");
              await form.getByLabel(/备注/).fill("办公服务");
              await check("add");
              await form.getByRole("button", { name: "保存" }).click();
              const remove = button("删除 corp.example:443 的分流预期");
              await remove.waitFor();
              await button("检查全部").click();
              for (const text of ["符合预期", "发生变化", "无法判断", "模拟走向 · 代理 · 备用"])
                await main.getByText(text, { exact: true }).waitFor();
              assert((await main.innerText()).includes("结果不能证明流量的实际走向"), "missing offline disclaimer");
              await check("verdicts");
              await remove.click();
              await remove.waitFor({ state: "detached" });
              assert(!await main.getByText("符合预期", { exact: true }).count(), "stale verdicts after deletion");
              const calls = await page.evaluate(() => window.calls);
              assert(calls.list_routing_expectations === 1 && calls.check_routing_expectations === 1 &&
                calls.add_routing_expectation === 1 && calls.remove_routing_expectation === 1 &&
                !calls.diagnose_target && !calls.get_core_connections, "unexpected offline IPC");
              await check("delete");
            }
            summary.contexts++;
          } catch (error) {
            throw Error([skin, theme, width, step, error.message, ...errors].join(" "));
          } finally {
            await page.close();
          }
        }
  console.log("Expectations", browser.version(), summary);
}

async function subscriptions(browser) {
  const summary = { contexts: 0, checks: 0, labels: 0, lowestContrast: Infinity };
  for (const skin of ["architectural-sketch", "jade-landscape"])
    for (const theme of ["light", "dark"])
      for (const [width, height] of [[320, 700], [1440, 900]]) {
        const errors = [];
        const page = await open(browser, { width, height, skin, theme, state: "subscriptions", errors });
        page.setDefaultTimeout(10000);
        const update = page.locator("main").getByRole("button", { name: "更新", exact: true }).first();
        const sheet = page.getByRole("dialog", { name: "确认更新订阅" });
        const confirm = sheet.getByRole("button", { name: "确认更新", exact: true });
        const assert = (ok, msg) => { if (!ok) throw Error(msg); };
        let step = "initial";
        async function check(label) {
          step = label;
          await page.evaluate(ready);
          const layout = await page.evaluate(() => {
            const root = document.documentElement;
            return {
              skin: root.dataset.uiTheme, dark: root.classList.contains("dark"),
              overflow: [...document.querySelectorAll("html,body,main,dialog[open],dialog[open] div,dialog[open] li,dialog[open] p")]
                .some((el) => el.scrollWidth > el.clientWidth),
              failed: document.querySelector("main").innerText.includes("界面渲染出现异常"),
            };
          });
          assert(layout.skin === skin && layout.dark === (theme === "dark") && !layout.overflow && !layout.failed,
            JSON.stringify(layout));
          const { checked, lowest, failures } = await page.evaluate(textContrast);
          assert(checked && !failures.length, "Label contrast: " + JSON.stringify(failures));
          assert(!errors.length, errors.join(", "));
          summary.labels += checked;
          summary.lowestContrast = Math.min(summary.lowestContrast, lowest);
          summary.checks++;
        }
        try {
          await page.keyboard.press("Control+3");
          await update.waitFor();
          await check("subscriptions");
          await update.click();
          await page.waitForFunction(() => window.calls.apply_subscription_refresh === 1);
          assert(!await sheet.count(), "low-impact confirmation");
          await update.click();
          await confirm.waitFor();
          const text = await sheet.innerText();
          const counts = await sheet.locator("dd").allTextContents();
          assert(counts.join() === "1,4,2,6" && ["原线路", "替代线路", "自动选择", "2 个策略组", "3 条中继链"]
            .every((word) => text.includes(word)), "incomplete impact summary");
          assert(!/ticket-|revision-|example.org/.test(text), "private metadata in sheet");
          await check("review");
          await page.keyboard.press("Escape");
          await sheet.waitFor({ state: "detached" });
          await page.waitForFunction(() => window.calls.discard_subscription_refresh === 1);
          assert(await page.evaluate(() => window.calls.apply_subscription_refresh === 1), "cancel applied changes");
          await update.click();
          await confirm.click();
          await page.waitForFunction(() => window.calls.apply_subscription_refresh === 2);
          await sheet.waitFor({ state: "detached" });
          await check("applied");
          await update.click();
          await confirm.click();
          await page.locator(".nova-toast").filter({ hasText: "请重新预览" }).waitFor();
          const calls = await page.evaluate(() => window.calls);
          assert(calls.preview_subscription_refresh === 4 && calls.apply_subscription_refresh === 3 &&
            !calls.refresh_subscription, "refresh bypassed its preview or retried");
          await check("revision changed");
          summary.contexts++;
        } catch (error) {
          throw Error([skin, theme, width, step, error.message, ...errors].join(" "));
        } finally {
          await page.close();
        }
      }
  console.log("Subscriptions", browser.version(), summary);
}

async function runtime(browser) {
  const summary = { contexts: 0, checks: 0, labels: 0, lowestContrast: Infinity };
  for (const [skin, sizes, mobileOs] of [
    ["architectural-sketch", [[320, 700], [1440, 900]], false],
    ["jade-landscape", [[320, 700], [1440, 900]], false],
    ["translucent-mist", [[320, 700]], true],
  ])
    for (const theme of ["light", "dark"])
      for (const [width, height] of sizes) {
        const errors = [];
        const page = await open(browser, { width, height, skin, theme, state: "runtime", mobileOs, errors });
        page.setDefaultTimeout(10000);
        const main = page.locator("main");
        const assert = (ok, message) => { if (!ok) throw Error(message); };
        const status = (id, phase) => page.evaluate(([i, p]) => window.runtime.status(i, p), [id, phase]);
        const waiting = (id) => page.waitForFunction((i) => window.runtime.pending.has(i), id);
        const finish = (id, host) => page.evaluate(([i, h]) => window.runtime.finish(i, h), [id, host]);
        let step = "initial";
        async function check(name) {
          step = name;
          await page.evaluate(ready);
          const layout = await page.evaluate(() => {
            const root = document.documentElement;
            const main = document.querySelector("main");
            const targets = main.querySelectorAll("[data-ruleset-phase], [role=status], [data-ruleset-phase] button, [role=status] button");
            return {
              skin: root.dataset.uiTheme, dark: root.classList.contains("dark"),
              overflow: [root, document.body, main, ...targets].some((el) => el.scrollWidth > el.clientWidth),
              failed: main.innerText.includes("界面渲染出现异常"),
            };
          });
          assert(layout.skin === skin && layout.dark === (theme === "dark") && !layout.overflow && !layout.failed,
            JSON.stringify(layout));
          const { checked, lowest, failures } = await page.evaluate(textContrast);
          assert(checked && !failures.length, "Label contrast: " + JSON.stringify(failures));
          assert(!errors.length, errors.join(", "));
          summary.checks++;
          summary.labels += checked;
          summary.lowestContrast = Math.min(summary.lowestContrast, lowest);
        }
        try {
          await page.waitForFunction(() => window.calls.get_components_health);
          const row = main.locator("[data-ruleset-phase]");
          const apply = main.getByRole("button", { name: "重启并应用", exact: true });
          await check("complete");
          assert(!await row.count(), "healthy rule row visible");
          for (const [phase, phrase] of [
            ["fallback_refilling", "正在补拉"],
            ["fallback_failed", "未能全部补齐"],
            ["refilled_pending_restart", "重启内核后生效"],
          ]) {
            await status(1, phase);
            await main.locator('[data-ruleset-phase="' + phase + '"]').filter({ hasText: phrase }).waitFor();
            await check(phase);
            assert(await row.count() === 1 && await apply.count() === Number(phase === "refilled_pending_restart"),
              "unexpected rule actions");
          }
          assert(!await page.evaluate(() => window.calls.core_restart), "automatic restart");
          await apply.click();
          await page.waitForFunction(() => window.runtime.restarted && document.querySelector("[data-ruleset-phase] button:disabled"));
          await page.evaluate(() => window.runtime.restarted());
          await row.waitFor({ state: "detached" });
          assert(await page.evaluate(() => window.calls.core_restart === 1), "duplicate restart");
          await check("applied");

          await status(null);
          await page.keyboard.press("Control+5");
          await main.getByText("代理服务未启动").waitFor();
          await check("stopped");
          const empty = main.getByText("当前无活跃连接");
          const retry = main.getByRole("button", { name: "重试", exact: true });
          const close = main.getByRole("button", { name: "断开", exact: true });
          const all = page.getByRole("button", { name: "断开全部", exact: true });
          await status(3);
          await waiting(3);
          await finish(3, null);
          await empty.waitFor();
          await check("zero");
          await status(4);
          await waiting(4);
          await finish(4, "failure");
          await retry.waitFor();
          assert(!await empty.count() && !await close.count() && await main.getByText(/连接列表刷新失败/).isVisible(),
            "failure mistaken for empty");
          await check("failed");
          await retry.click();
          await waiting(4);
          await finish(4, "old.example");
          const old = main.getByText(/old\.example/);
          await old.waitFor();
          assert(await close.isEnabled() && await all.isEnabled(), "healthy row locked");
          await check("healthy");
          await page.clock.fastForward(2600);
          await waiting(4);
          await finish(4, "failure");
          await main.getByText(/当前显示 \d+ 秒前的数据/).waitFor();
          assert(await old.isVisible() && await close.isDisabled() && await all.isDisabled(), "unsafe stale snapshot");
          await check("stale");

          // Keep PID, endpoint and timestamps unchanged. Only the generation advances.
          await retry.click();
          await waiting(4);
          await status(5);
          await waiting(5);
          assert(!await old.count() && !await retry.count() && !await close.count(), "retained superseded rows");
          await check("switching");
          await finish(5, "fresh.example");
          const fresh = main.getByText(/fresh\.example/);
          await fresh.waitFor();
          await finish(4, "late.example");
          await check("switched");
          assert(await fresh.isVisible() && !await main.getByText(/late\.example/).count(), "late reply replaced fresh data");
          await status(null);
          await main.getByText("代理服务未启动").waitFor();
          assert(!await fresh.count() && !await close.count(), "stopped rows still visible");
          assert(!errors.length, errors.join(", "));
          summary.contexts++;
        } catch (error) {
          throw Error([skin, theme, width, step, error.message, ...errors].join(" "));
        } finally {
          await page.close();
        }
      }
  console.log("Runtime", browser.version(), summary);
}
async function bench(browser) {
  for (const [width, height, skin, mobileOs] of [
    [widths[1][0], widths[1][1], "translucent-mist", true],
    [widths[4][0], widths[4][1], "architectural-sketch", false],
  ]) {
    const page = await open(browser, {
      width,
      height,
      skin,
      theme: "light",
      state: "loaded",
      mobileOs,
      errors: [],
    });
    const samples = [];
    for (let i = 0; i < 10; i++) {
      if (i > 0) {
        await page.keyboard.press("Control+1");
        await page.waitForSelector(".dashboard-fg-layer", { state: "attached" });
      }
      await page.waitForFunction(() => window.calls["plugin:event|listen"]);
      const result = await page.evaluate(
        () =>
          new Promise((resolve) => {
            const main = document.querySelector("main");
            const timer = setTimeout(
              () => resolve({ timeout: true, text: main.innerText.slice(0, 60) }),
              6000,
            );
            const observer = new MutationObserver(() => {
              const buttons = main.querySelectorAll('button[aria-label="断开"]');
              if (buttons.length < 80) return;
              observer.disconnect();
              clearTimeout(timer);
              const ms = performance.now() - window.feedStarted;
              resolve({ ms, buttons: buttons.length, elements: main.querySelectorAll("*").length });
            });
            observer.observe(main, { childList: true, subtree: true });
            window.dispatchEvent(new KeyboardEvent("keydown", { key: "5", ctrlKey: true }));
          }),
      );
      if (result.timeout) throw Error(JSON.stringify(result));
      if (i) samples.push(result);
    }
    samples.sort((a, b) => a.ms - b.ms);
    console.log(
      width,
      "median",
      samples[4],
      "samples",
      samples.map((s) => s.ms.toFixed(1)),
    );
    await page.close();
  }
}
async function previews(browser, directory, filter = ".") {
  if (!directory) throw Error("Pass an output directory after previews");
  await mkdir(directory, { recursive: true });
  const files = new RegExp(filter);
  let saved = 0;
  for (const [prefix, skin] of [
    ["mist", "translucent-mist"], ["arch", "architectural-sketch"], ["celestial", "celestial-atlas"], ["jade", "jade-landscape"],
  ]) {
    const mobileOnly = mobileOnlySkins.includes(skin);
    const previewWidths = mobileOnly ? [widths[1]] : [widths[4], widths[1]];
    for (const theme of ["light", "dark"]) {
      for (const [width, height] of previewWidths) {
        const mobile = width < 768;
        const idleDefault = mobile || prefix === "jade";
        const base = [prefix, theme, mobile ? "mobile" : "desktop"].join("-");
        const scenes = [
          ["connected", 1, idleDefault ? "dashboard-connected" : "dashboard", "停止服务"],
          ["idle", 1, idleDefault ? "dashboard" : "dashboard-idle", "启动服务"],
          ["connected", 2, "proxies", "东京 · 01"],
          ["empty", 5, "connections-empty", "代理服务未启动"],
          ["empty", 6, "logs-empty", "控制台已就绪"],
          ["connected", 3, "subscriptions", "星港专线"],
          ["connected", 4, "rules", "自定义分流规则"],
          ["connected", 1, "skinpicker", "停止服务"],
        ];
        if (prefix !== "arch") scenes.push(["busy", 1, "dashboard-busy", "正在启动内核"]);
        for (const [state, tab, scene, text] of scenes) {
          const name = base + "-" + scene + ".png";
          if (!files.test(name)) continue;
          const errors = [];
          const page = await open(browser, { skin, theme, width, height, state, preview: true, mobileOs: mobileOnly, errors });
          try {
            await page.waitForFunction(() => window.calls.get_components_health);
            if (tab !== 1) await page.keyboard.press("Control+" + tab);
            await page.waitForFunction((text) => document.querySelector("main").innerText.includes(text), text);
            if (tab === 1 && state === "connected") {
              await page.waitForFunction(() => window.calls.get_core_traffic);
              // Populate the real 30-sample history through the normal IPC polling path.
              await page.clock.runFor(30000);
            }
            if (scene === "skinpicker") {
              if (mobile) await page.getByRole("button", { name: "打开导航菜单", exact: true }).click();
              await page.getByRole("button", { name: "界面主题风格", exact: true }).first().click();
              await page.locator("dialog[open] button[aria-pressed]").first().waitFor();
              if (prefix === "jade")
                await page.locator('dialog[open] button[aria-pressed="true"]').scrollIntoViewIfNeeded();
            }
            await page.evaluate(ready);
            if (!(await page.evaluate((id) => document.documentElement.dataset.uiTheme === id, skin)))
              throw Error("Skin was not applied");
            if (prefix === "jade" && scene.startsWith("dashboard")) {
              const hero = mobile ? "mobile-hero" : state === "connected" ? "desktop-connected" : "desktop-idle";
              const art = await page.evaluate(() => [...document.images]
                .filter((img) => img.checkVisibility() && img.naturalWidth)
                .map((img) => img.currentSrc));
              for (const file of ["heroes/" + hero, "buttons/power-ring-" + state]) {
                if (!art.some((src) => src.endsWith("/jade-landscape/" + file + ".webp")))
                  throw Error("Missing dashboard art: " + file);
              }
            }
            if (prefix === "jade" || prefix === "mist") {
              const { checked, failures } = await page.evaluate(textContrast);
              if (!checked || failures.length) throw Error("Label contrast: " + JSON.stringify(failures));
            }
            await page.screenshot({ path: path.join(directory, name), animations: "disabled" });
            if (errors.length) throw Error(errors.join(", "));
            console.log(name);
            saved++;
          } catch (error) {
            throw Error(name + ": " + error.message);
          } finally {
            await page.close();
          }
        }
      }
    }
  }
  if (!saved) throw Error("No matching previews");
}
const counts = { pages: 0, sheets: 0, drawers: 0, toasts: 0, labels: 0 };
let lowestContrast = Infinity;
const jade = { labels: 0, lowestContrast: Infinity };
async function audit(browser, options) {
  const { skin, theme, width, state, mobileOs } = options;
  const label = [skin, theme, width, state].join(" ") + (options.narrow ? " narrow" : "");
  const errors = [];
  const page = await open(browser, { ...options, errors });
  const expectedSkins = mobileOs ? skins : skins.filter((id) => !mobileOnlySkins.includes(id));
  const expectedCovers = mobileOs
    ? covers
    : covers.filter((file) => !mobileOnlySkins.some((id) => file.startsWith(id + "/")));
  const check = (cond, detail) => {
    if (!cond) errors.push(detail);
  };
  const checkLabels = async (step) => {
    const { checked, lowest, failures } = await page.evaluate(textContrast);
    counts.labels += checked;
    if (skin === "jade-landscape") {
      jade.labels += checked;
      jade.lowestContrast = Math.min(jade.lowestContrast, lowest);
    }
    lowestContrast = Math.min(lowestContrast, lowest);
    check(checked && !failures.length, [step, "label contrast", ...failures]);
  };
  try {
    for (let tab = 1; tab <= 7; tab++) {
      if (tab !== 1) await page.keyboard.press("Control+" + tab);
      const command = [
        null,
        "get_components_health",
        "list_groups",
        "list_subscriptions",
        "list_routing_rules",
        "get_core_connections",
        "core_logs",
        mobileOs ? "get_app_settings" : "get_autostart_status",
      ][tab];
      if (tab === 3) await page.getByRole("button", { name: "添加订阅", exact: true }).first().waitFor();
      if (tab !== 5 || state !== "empty") await page.waitForFunction((key) => window.calls[key], command);
      // IPC invocation only means the request started. Wait for the UI outcome
      // before sampling layout or pressing a button disabled until data arrives.
      if (tab === 2 && state === "loaded")
        await page.waitForFunction(() => document.querySelector("main").innerText.includes("512"));
      if (tab === 5) {
        if (state === "empty")
          await page.waitForFunction(() => document.querySelector("main").innerText.includes("代理服务未启动"));
        else if (state === "failure")
          await page.locator("main [role=status]").filter({ hasText: "连接列表刷新失败" }).first().waitFor();
        else
          await page.locator('main button[aria-label="断开"]').nth(state === "loaded" ? 79 : 2).waitFor();
      }
      if (tab === 7) {
        if (mobileOs) await page.locator("main [role=switch]").first().waitFor();
        else await page.getByRole("switch", { name: "开机自动启动" }).first().waitFor();
      }
      await page.evaluate(ready);
      if (tab === 4 && state === "failure") {
        // The notebook hover background used to hide the retry button text.
        await page.locator("main .sketch-banner-danger button").first().hover();
      }
      await checkLabels(tab);
      const info = await page.evaluate(() => {
        const main = document.querySelector("main");
        const visible = (e) => e.checkVisibility() && e.getBoundingClientRect().width > 0;
        const unnamed = [...document.querySelectorAll("button")].filter(
          (e) =>
            visible(e) &&
            !(
              e.getAttribute("aria-label") ||
              e.textContent.trim() ||
              e.title ||
              e.getAttribute("aria-labelledby")
            ),
        );
        const cropped = [...document.querySelectorAll("button,main input,main select")].filter((e) => {
          if (!visible(e)) return false;
          const r = e.getBoundingClientRect();
          if (r.left >= -1 && r.right <= innerWidth + 1) return false;
          for (let p = e.parentElement; p && p != main; p = p.parentElement)
            if (["scroll", "auto"].includes(getComputedStyle(p).overflowX)) return false;
          return true;
        });
        const skin = document.documentElement.dataset.uiTheme;
        return {
          inactive: [...document.images]
            .map((img) => img.getAttribute("src"))
            .filter((src) => src?.startsWith("/themes/") && !src.startsWith("/themes/" + skin + "/")),
          over: Math.max(
            ...[document.documentElement, document.body, main].map((x) => x.scrollWidth - x.clientWidth),
          ),
          unnamed: unnamed.map((e) => e.outerHTML.slice(0, 92)).slice(0, 2),
          cropped: cropped.map((e) => e.outerHTML.slice(0, 92)).slice(0, 2),
          body: main.innerText.slice(0, 140),
          filterClips: [...main.querySelectorAll(".sketch-segment-item")].some(
            (e) => visible(e) && e.scrollWidth > e.clientWidth + 1,
          ),
          visible: main.querySelectorAll('button[aria-label="断开"]').length,
          skin,
          dark: document.documentElement.classList.contains("dark"),
        };
      });
      if (process.env.DEBUG)
        console.log(label, tab, info.body.replaceAll("\n", " ").slice(0, 32), info.visible);
      counts.pages++;
      check(info.skin === skin && info.dark === (theme === "dark"), [tab, "skin"]);
      check(!info.inactive.length, [tab, "inactive skin images", ...info.inactive.slice(0, 2)]);
      check(info.over <= 0, [tab, "overflow", info.over]);
      check(!info.unnamed.length, [tab, "unnamed", ...info.unnamed]);
      check(!info.cropped.length, [tab, "cropped", ...info.cropped]);
      check(info.body && !info.body.includes("界面渲染出现异常"), [tab, "failed render"]);
      if (tab === 5 && state === "failure")
        check(
          (await page.locator("main [role=status]").filter({ hasText: "连接列表刷新失败" }).count()) === 1,
          [tab, "missing failed read"],
        );
      if (tab === 7) {
        if (mobileOs) {
          check((await page.getByRole("switch", { name: "开机自动启动" }).count()) === 0, [
            tab,
            "desktop autostart shown on mobile",
          ]);
        } else {
          check((await page.getByRole("switch", { name: "开机自动启动" }).count()) === 1, [
            tab,
            "duplicate settings",
          ]);
        }
      }
      if (tab === 1) {
        if (width < 768) {
          const unused = await page.evaluate(() => performance.getEntriesByType("resource")
            .some((entry) => entry.name.endsWith("/heroes/sidebar-emblem.webp")));
          check(!unused, [tab, "downloaded hidden desktop emblem"]);
        }
        for (const pair of await page.evaluate(palette)) {
          lowestContrast = Math.min(lowestContrast, pair.ratio);
          check(pair.ratio >= 4.5, [tab, "contrast", pair]);
        }
        await page.evaluate(() =>
          window.fire("core://health-alert", { node_name: "测试", failure_count: 3 }),
        );
        const toast = page.locator(".nova-toast").first();
        await toast.waitFor();
        await checkLabels("toast");
        const placed = await toast.evaluate((el) => {
          const r = el.getBoundingClientRect(),
            bar = document.querySelector("header");
          return (
            r.left >= 0 &&
            r.right <= innerWidth &&
            r.bottom <= innerHeight &&
            (innerWidth >= 768 || r.top >= bar.getBoundingClientRect().bottom)
          );
        });
        counts.toasts++;
        check(placed, [tab, "toast"]);
        await toast.locator("button").last().click();
      }
      if (tab === 2 && state === "loaded") check(info.body.includes("512"), [tab, "missing nodes"]);
      if (tab === 2 && skin === "celestial-atlas" && width >= 768 && state === "loaded") {
        const selected = page.locator(".sketch-node-card-selected").first();
        await selected.waitFor();
        check(await selected.evaluate((card) =>
          getComputedStyle(card, "::before").content === "none" &&
          getComputedStyle(card, "::after").content === "none" &&
          !!card.querySelector('img[src$="/active-wing.webp"]')),
          [tab, "rounded active node decoration"]);
      }
      if (tab === 5) {
        check(!info.filterClips, [tab, "network filter label overflow"]);
        if (state === "loaded")
          check(info.visible === 80 && info.body.includes("1024"), [tab, "row count", info.visible]);
      }
      const modal = ["", "界面主题风格", "添加节点", "添加订阅", "添加规则", "断开全部"][tab];
      if (modal && (tab !== 5 || state === "loaded" || state === "long")) {
        const menu = page.getByRole("button", { name: "打开导航菜单", exact: true });
        const drawer = tab === 1 && width < 768;
        if (drawer) {
          await menu.focus();
          await page.keyboard.press("Enter");
          await page.locator("dialog.nova-drawer[open]").waitFor();
          await checkLabels("drawer");
          counts.drawers++;
        }
        const trigger = page.getByRole("button", { name: modal, exact: true }).first();
        await trigger.focus();
        await page.keyboard.press("Enter");
        const dialog = page.locator("dialog.nova-modal-dialog[open]").last();
        await page.waitForFunction(() => {
          const d = document.querySelector("dialog.nova-modal-dialog[open]");
          return (
            d && !d.querySelector("h2")?.textContent.includes("加载中") && d.contains(document.activeElement)
          );
        });
        await page.evaluate(ready);
        await checkLabels("dialog " + tab);
        if (tab === 1) {
          const cards = dialog.locator("button[aria-pressed]");
          check((await cards.count()) === expectedSkins.length, [tab, "skin count"]);
          for (const file of expectedCovers) {
            // Moonlit's selected card also has a pencil bow with its own dark filter.
            const cover = cards.locator(`img[src="/themes/${file}"]`);
            check(await cover.evaluateAll((images) =>
              images.length === 1 && !getComputedStyle(images[0]).filter.includes("invert(")),
              [tab, "missing, duplicate or inverted cover", file]);
            if (file.startsWith("moonlit-sketch/")) {
              // A08 is transparent graphite. It needs light paper even in a dark picker.
              const paper = await cover.evaluate((img) => getComputedStyle(img).backgroundColor);
              check(/^rgb\(/.test(paper) && paper.match(/\d+/g).every((v) => Number(v) > 165),
                [tab, "moonlit cover paper", paper]);
            }
          }
          if (!mobileOs) {
            for (const mobileId of mobileOnlySkins) {
              check(
                (await cards.locator(`img[src^="/themes/${mobileId}/"]`).count()) === 0,
                [tab, "mobile-only skin leaked to desktop picker", mobileId]
              );
            }
          }
        }
        const focus = () => dialog.evaluate((d) => d.contains(document.activeElement));
        check(await focus(), [tab, "initial focus"]);
        await page.keyboard.press("Tab");
        check(await focus(), [tab, "tab"]);
        check(
          await dialog.evaluate(
            (d) =>
              d.scrollWidth === d.clientWidth &&
              [...d.querySelectorAll("*")].every(
                (e) => getComputedStyle(e).overflowY !== "auto" || e.scrollWidth === e.clientWidth,
              ),
          ),
          [tab, "modal overflow"],
        );
        const outline = await page.evaluate(() => {
          const el = document.activeElement,
            style = getComputedStyle(el);
          return (
            el.matches(":focus-visible") && (style.outlineStyle !== "none" || style.boxShadow !== "none")
          );
        });
        check(outline, [tab, "tab outline"]);
        if (state === "failure")
          await dialog.getByRole("button", { name: "关闭", exact: true }).first().press("Enter");
        else await page.keyboard.press("Escape");
        await dialog.waitFor({ state: "detached" });
        counts.sheets++;
        check(await (drawer ? menu : trigger).evaluate((e) => document.activeElement === e), [
          tab,
          "return focus",
        ]);
      }
    }
  } catch (e) {
    errors.push(e.message.slice(0, 330));
  } finally {
    await page.close();
  }
  if (errors.length) console.log(label, JSON.stringify(errors));
  return errors.length;
}
(async () => {
  const b = await chromium.launch({
    executablePath: process.env.CHROMIUM,
    args: ["--disable-gpu", "--disable-dev-shm-usage"],
  });
  try {
    if (process.argv[2] === "expectations") return await expectations(b);
    if (process.argv[2] === "subscriptions") return await subscriptions(b);
    if (process.argv[2] === "runtime") return await runtime(b);
    if (process.argv[2] === "bench") return await bench(b);
    if (process.argv[2] === "previews") return await previews(b, process.argv[3], process.argv[4]);
    if (process.argv[2] === "desktop-guard") {
      const errors = [];
      const page = await open(b, {
        width: 1440,
        height: 900,
        theme: "light",
        skin: "translucent-mist",
        state: "loaded",
        mobileOs: false,
        errors,
      });
      try {
        await page.waitForFunction(() => window.calls.get_components_health);
        await page.evaluate(ready);
        const applied = await page.evaluate(() => document.documentElement.dataset.uiTheme);
        if (applied !== "architectural-sketch") throw Error("Desktop did not fall back: " + applied);
        const mistImgs = await page.evaluate(() =>
          [...document.images].filter((img) => (img.getAttribute("src") || "").includes("/translucent-mist/")).length
        );
        if (mistImgs !== 0) throw Error("Desktop mounted mist images: " + mistImgs);
        await page.getByRole("button", { name: "界面主题风格", exact: true }).first().click();
        const dialog = page.locator("dialog.nova-modal-dialog[open]").last();
        await dialog.locator("button[aria-pressed]").first().waitFor();
        const cardCount = await dialog.locator("button[aria-pressed]").count();
        const hasMistText = await dialog.evaluate((d) => d.innerText.includes("琉璃微光"));
        if (cardCount !== skins.length - mobileOnlySkins.length || hasMistText) {
          throw Error(`Desktop picker leaked mobile-only skin (cards=${cardCount}, hasMist=${hasMistText})`);
        }
        if (errors.length) throw Error(errors.join(", "));
        console.log("desktop-guard ok:", { applied, cardCount, mistImgs });
      } finally {
        await page.close();
      }
      return;
    }
    const items = [], filter = process.argv[2] ? new RegExp(process.argv[2]) : null;
    for (const skin of skins) {
      const mobileOnly = mobileOnlySkins.includes(skin);
      const skinWidths = mobileOnly ? widths.filter(([w]) => w < 768) : widths;
      for (const theme of ["light", "dark"]) {
        for (const [width, height] of skinWidths)
          for (const state of cases) {
            if (filter && !filter.test([skin, theme, width, state].join(" "))) continue;
            items.push({ width, height, theme, skin, state, mobileOs: mobileOnly });
          }
        for (const [width, height] of [[320, 700], [360, 800]]) {
          if (filter && !filter.test([skin, theme, width, "long narrow"].join(" "))) continue;
          items.push({ width, height, theme, skin, state: "long", narrow: true, mobileOs: mobileOnly });
        }
      }
    }
    const narrow = items.filter((item) => item.narrow).length;
    let failed = 0,
      cursor = 0,
      done = 0;
    console.log("Chromium", b.version());
    await Promise.all(
      Array.from({ length: 3 }, async () => {
        while (cursor < items.length) {
          const index = cursor++;
          if (await audit(b, items[index])) failed++;
          if (++done % 20 === 0) console.log({ done, failed, ...counts });
        }
      }),
    );
    console.log({ total: items.length, matrix: items.length - narrow, narrow, failed, ...counts, lowestContrast, jade });
    if (failed || !items.length) process.exitCode = 1;
  } finally {
    await b.close();
  }
})();
