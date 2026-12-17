/*
 * Colour themes. Loaded in <head> before the page renders, so the saved
 * theme applies without a flash of the default.
 *
 * Every theme fills the 26 Catppuccin palette slots (the UI was built on
 * Catppuccin Mocha). Colours come from each theme's published palette.
 * A slot the theme has no colour for is written as a mix of two of its own
 * colours: [a, b, share of b], where a and b are slot names or hex values.
 * Slots left out entirely are derived the same way (see DERIVED).
 *
 * Readability is checked when a theme is applied: text and the red used for
 * bad values must reach 4.5:1 against every background, the other accents
 * 3:1. A colour that falls short is lightened (dark themes) or darkened
 * (light themes) until it passes; `muxtasticThemes.report()` lists every
 * such change.
 */
(function () {
  "use strict";

  const STORAGE_KEY = "muxtastic.theme";
  const DEFAULT_DARK = "catppuccin-mocha";
  const DEFAULT_LIGHT = "catppuccin-latte";

  const THEMES = [
    {
      id: "catppuccin-mocha", name: "Catppuccin Mocha", scheme: "dark",
      glow: "#302d41",
      p: {
        rosewater: "#f5e0dc", flamingo: "#f2cdcd", pink: "#f5c2e7", mauve: "#cba6f7", red: "#f38ba8",
        maroon: "#eba0ac", peach: "#fab387", yellow: "#f9e2af", green: "#a6e3a1", teal: "#94e2d5",
        sky: "#89dceb", sapphire: "#74c7ec", blue: "#89b4fa", lavender: "#b4befe", text: "#cdd6f4",
        subtext1: "#bac2de", subtext0: "#a6adc8", overlay2: "#9399b2", overlay1: "#7f849c",
        overlay0: "#6c7086", surface2: "#585b70", surface1: "#45475a", surface0: "#313244",
        base: "#1e1e2e", mantle: "#181825", crust: "#11111b",
      },
    },
    {
      id: "catppuccin-macchiato", name: "Catppuccin Macchiato", scheme: "dark",
      p: {
        rosewater: "#f4dbd6", flamingo: "#f0c6c6", pink: "#f5bde6", mauve: "#c6a0f6", red: "#ed8796",
        maroon: "#ee99a0", peach: "#f5a97f", yellow: "#eed49f", green: "#a6da95", teal: "#8bd5ca",
        sky: "#91d7e3", sapphire: "#7dc4e4", blue: "#8aadf4", lavender: "#b7bdf8", text: "#cad3f5",
        subtext1: "#b8c0e0", subtext0: "#a5adcb", overlay2: "#939ab7", overlay1: "#8087a2",
        overlay0: "#6e738d", surface2: "#5b6078", surface1: "#494d64", surface0: "#363a4f",
        base: "#24273a", mantle: "#1e2030", crust: "#181926",
      },
    },
    {
      id: "catppuccin-frappe", name: "Catppuccin Frappé", scheme: "dark",
      p: {
        rosewater: "#f2d5cf", flamingo: "#eebebe", pink: "#f4b8e4", mauve: "#ca9ee6", red: "#e78284",
        maroon: "#ea999c", peach: "#ef9f76", yellow: "#e5c890", green: "#a6d189", teal: "#81c8be",
        sky: "#99d1db", sapphire: "#85c1dc", blue: "#8caaee", lavender: "#babbf1", text: "#c6d0f5",
        subtext1: "#b5bfe2", subtext0: "#a5adce", overlay2: "#949cbb", overlay1: "#838ba7",
        overlay0: "#737994", surface2: "#626880", surface1: "#51576d", surface0: "#414559",
        base: "#303446", mantle: "#292c3c", crust: "#232634",
      },
    },
    {
      id: "tokyo-night", name: "Tokyo Night", scheme: "dark",
      accent: "blue", accentStrong: "mauve",
      p: {
        base: "#1a1b26", mantle: "#16161e", crust: "#0c0e14", surface0: "#292e42", surface1: "#3b4261",
        surface2: "#414868", overlay0: "#545c7e", overlay1: "#565f89", overlay2: "#737aa2",
        subtext0: "#a9b1d6", subtext1: "#a9b1d6", text: "#c0caf5",
        red: "#f7768e", maroon: "#db4b4b", peach: "#ff9e64", yellow: "#e0af68", green: "#9ece6a",
        teal: "#73daca", sky: "#7dcfff", sapphire: "#2ac3de", blue: "#7aa2f7", lavender: "#9d7cd8",
        mauve: "#bb9af7", pink: "#ff007c", flamingo: "#1abc9c", rosewater: "#b4f9f8",
      },
    },
    {
      id: "tokyo-night-storm", name: "Tokyo Night Storm", scheme: "dark",
      accent: "blue", accentStrong: "mauve",
      p: {
        base: "#24283b", mantle: "#1f2335", crust: "#1b1e2d", surface0: "#292e42", surface1: "#3b4261",
        surface2: "#414868", overlay0: "#545c7e", overlay1: "#565f89", overlay2: "#737aa2",
        subtext0: "#a9b1d6", subtext1: "#a9b1d6", text: "#c0caf5",
        red: "#f7768e", maroon: "#db4b4b", peach: "#ff9e64", yellow: "#e0af68", green: "#9ece6a",
        teal: "#73daca", sky: "#7dcfff", sapphire: "#2ac3de", blue: "#7aa2f7", lavender: "#9d7cd8",
        mauve: "#bb9af7", pink: "#ff007c", flamingo: "#1abc9c", rosewater: "#b4f9f8",
      },
    },
    {
      id: "dracula", name: "Dracula", scheme: "dark",
      accent: "mauve", accentStrong: "pink",
      p: {
        base: "#282a36", mantle: "#21222c", crust: "#191a21", surface0: "#44475a", overlay0: "#6272a4",
        text: "#f8f8f2", red: "#ff5555", peach: "#ffb86c", yellow: "#f1fa8c", green: "#50fa7b",
        sky: "#8be9fd", mauve: "#bd93f9", pink: "#ff79c6",
        blue: ["#8be9fd", "#bd93f9", 0.5],
      },
    },
    {
      id: "nord", name: "Nord", scheme: "dark",
      accent: "sky", accentStrong: "blue",
      p: {
        base: "#2e3440", mantle: ["#2e3440", "#000000", 0.12], crust: ["#2e3440", "#000000", 0.22],
        surface0: "#3b4252", surface1: "#434c5e", surface2: "#4c566a", overlay0: "#616e88",
        subtext0: "#d8dee9", subtext1: "#e5e9f0", text: "#eceff4",
        red: "#bf616a", peach: "#d08770", yellow: "#ebcb8b", green: "#a3be8c", mauve: "#b48ead",
        teal: "#8fbcbb", sky: "#88c0d0", blue: "#81a1c1", sapphire: "#5e81ac",
      },
    },
    {
      id: "gruvbox-dark", name: "Gruvbox Dark", scheme: "dark",
      accent: "yellow", accentStrong: "peach",
      p: {
        base: "#282828", mantle: "#1d2021", crust: ["#1d2021", "#000000", 0.3],
        surface0: "#3c3836", surface1: "#504945", surface2: "#665c54", overlay0: "#7c6f64",
        overlay1: "#928374", overlay2: "#a89984", subtext0: "#bdae93", subtext1: "#d5c4a1", text: "#ebdbb2",
        red: "#fb4934", maroon: "#cc241d", peach: "#fe8019", yellow: "#fabd2f", green: "#b8bb26",
        teal: "#8ec07c", blue: "#83a598", mauve: "#d3869b",
      },
    },
    {
      id: "one-dark", name: "One Dark", scheme: "dark",
      accent: "blue", accentStrong: "mauve",
      p: {
        base: "#282c34", mantle: "#21252b", crust: "#181a1f", surface0: "#2c313a", surface1: "#3e4451",
        surface2: "#4b5263", overlay0: "#5c6370", text: "#abb2bf",
        red: "#e06c75", maroon: "#be5046", peach: "#d19a66", yellow: "#e5c07b", green: "#98c379",
        teal: "#56b6c2", blue: "#61afef", mauve: "#c678dd",
      },
    },
    {
      id: "rose-pine", name: "Rosé Pine", scheme: "dark",
      accent: "mauve", accentStrong: "rosewater",
      p: {
        base: "#191724", mantle: "#1f1d2e", crust: ["#191724", "#000000", 0.25],
        surface0: "#26233a", surface1: "#403d52", surface2: "#524f67", overlay0: "#6e6a86",
        overlay2: "#908caa", text: "#e0def4",
        red: "#eb6f92", yellow: "#f6c177", rosewater: "#ebbcba", teal: "#31748f", green: "#9ccfd8",
        mauve: "#c4a7e7", peach: ["#eb6f92", "#f6c177", 0.5],
        sky: ["#9ccfd8", "#e0def4", 0.4], blue: ["#9ccfd8", "#c4a7e7", 0.4],
      },
    },
    {
      id: "kanagawa", name: "Kanagawa", scheme: "dark",
      accent: "blue", accentStrong: "mauve",
      p: {
        base: "#1f1f28", mantle: "#16161d", crust: ["#16161d", "#000000", 0.3],
        surface0: "#2a2a37", surface1: "#363646", surface2: "#54546d", overlay0: "#727169",
        subtext0: "#c8c093", text: "#dcd7ba",
        red: "#e46876", maroon: "#c34043", flamingo: "#ff5d62", peach: "#ffa066", yellow: "#e6c384",
        green: "#98bb6c", teal: "#7aa89f", sky: "#7fb4ca", sapphire: "#a3d4d5", blue: "#7e9cd8",
        mauve: "#957fb8", lavender: "#938aa9", pink: "#d27e99",
      },
    },
    {
      id: "everforest", name: "Everforest", scheme: "dark",
      accent: "green", accentStrong: "teal",
      p: {
        base: "#2d353b", mantle: "#232a2e", crust: ["#232a2e", "#000000", 0.25],
        surface0: "#343f44", surface1: "#3d484d", surface2: "#475258", overlay0: "#7a8478",
        overlay1: "#859289", overlay2: "#9da9a0", text: "#d3c6aa",
        red: "#e67e80", peach: "#e69875", yellow: "#dbbc7f", green: "#a7c080", teal: "#83c092",
        blue: "#7fbbb3", mauve: "#d699b6",
      },
    },
    {
      id: "solarized-dark", name: "Solarized Dark", scheme: "dark",
      accent: "blue", accentStrong: "mauve",
      p: {
        base: "#002b36", mantle: "#073642", crust: ["#002b36", "#000000", 0.2],
        surface0: ["#073642", "#586e75", 0.35], surface1: ["#073642", "#586e75", 0.7], surface2: "#586e75",
        overlay0: "#586e75", overlay2: "#657b83", subtext0: "#839496", subtext1: "#93a1a1", text: "#93a1a1",
        red: "#dc322f", peach: "#cb4b16", yellow: "#b58900", green: "#859900", teal: "#2aa198",
        blue: "#268bd2", mauve: "#6c71c4", pink: "#d33682",
      },
    },
    {
      id: "catppuccin-latte", name: "Catppuccin Latte", scheme: "light",
      p: {
        rosewater: "#dc8a78", flamingo: "#dd7878", pink: "#ea76cb", mauve: "#8839ef", red: "#d20f39",
        maroon: "#e64553", peach: "#fe640b", yellow: "#df8e1d", green: "#40a02b", teal: "#179299",
        sky: "#04a5e5", sapphire: "#209fb5", blue: "#1e66f5", lavender: "#7287fd", text: "#4c4f69",
        subtext1: "#5c5f77", subtext0: "#6c6f85", overlay2: "#7c7f93", overlay1: "#8c8fa1",
        overlay0: "#9ca0b0", surface2: "#acb0be", surface1: "#bcc0cc", surface0: "#ccd0da",
        base: "#eff1f5", mantle: "#e6e9ef", crust: "#dce0e8",
      },
    },
    {
      id: "tokyo-night-day", name: "Tokyo Night Day", scheme: "light",
      accent: "blue", accentStrong: "mauve",
      p: {
        base: "#e1e2e7", mantle: "#d0d5e3", crust: "#c4c8da", surface0: "#a8aecb", surface1: "#a1a6c5",
        surface2: "#8990b3", overlay0: "#848cb5", overlay1: "#68709a", overlay2: "#6172b0",
        subtext0: "#6172b0", subtext1: "#6172b0", text: "#3760bf",
        red: "#f52a65", maroon: "#c64343", peach: "#b15c00", yellow: "#8c6c3e", green: "#587539",
        teal: "#118c74", sky: "#007197", sapphire: "#188092", blue: "#2e7de9", mauve: "#9854f1",
        lavender: "#7847bd", rosewater: "#387068",
      },
    },
    {
      id: "gruvbox-light", name: "Gruvbox Light", scheme: "light",
      accent: "yellow", accentStrong: "peach",
      p: {
        base: "#fbf1c7", mantle: "#f2e5bc", crust: "#ebdbb2", surface0: "#d5c4a1", surface1: "#bdae93",
        surface2: "#a89984", overlay0: "#928374", overlay1: "#7c6f64", overlay2: "#665c54",
        subtext0: "#665c54", subtext1: "#504945", text: "#3c3836",
        red: "#9d0006", maroon: "#cc241d", peach: "#af3a03", yellow: "#b57614", green: "#79740e",
        teal: "#427b58", blue: "#076678", mauve: "#8f3f71",
      },
    },
    {
      id: "solarized-light", name: "Solarized Light", scheme: "light",
      accent: "blue", accentStrong: "mauve",
      p: {
        base: "#fdf6e3", mantle: "#eee8d5", crust: ["#eee8d5", "#93a1a1", 0.25],
        surface0: ["#eee8d5", "#93a1a1", 0.4], surface1: ["#eee8d5", "#93a1a1", 0.7], surface2: "#93a1a1",
        overlay0: "#93a1a1", overlay2: "#839496", subtext0: "#657b83", subtext1: "#586e75", text: "#586e75",
        red: "#dc322f", peach: "#cb4b16", yellow: "#b58900", green: "#859900", teal: "#2aa198",
        blue: "#268bd2", mauve: "#6c71c4", pink: "#d33682",
      },
    },
    {
      id: "rose-pine-dawn", name: "Rosé Pine Dawn", scheme: "light",
      accent: "mauve", accentStrong: "rosewater",
      p: {
        base: "#faf4ed", mantle: "#fffaf3", crust: "#f2e9e1", surface0: "#dfdad9", surface1: "#cecacd",
        surface2: "#9893a5", overlay0: "#9893a5", overlay2: "#797593", text: "#575279",
        red: "#b4637a", yellow: "#ea9d34", rosewater: "#d7827e", teal: "#286983", green: "#56949f",
        mauve: "#907aa9", peach: ["#b4637a", "#ea9d34", 0.5],
        sky: ["#56949f", "#286983", 0.4], blue: ["#286983", "#907aa9", 0.4],
      },
    },
  ];

  /** Slots a theme may leave out, derived in this order from earlier ones. */
  const DERIVED = [
    ["sky", "blue", "green", 0.4],
    ["teal", "green", "sky", 0.5],
    ["sapphire", "blue", "sky", 0.5],
    ["pink", "mauve", "red", 0.5],
    ["lavender", "blue", "mauve", 0.5],
    ["maroon", "red", "pink", 0.5],
    ["flamingo", "red", "text", 0.35],
    ["rosewater", "peach", "text", 0.45],
    ["surface1", "surface0", "overlay0", 0.33],
    ["surface2", "surface0", "overlay0", 0.66],
    ["overlay1", "overlay0", "text", 0.2],
    ["overlay2", "overlay0", "text", 0.4],
    ["subtext0", "overlay2", "text", 0.35],
    ["subtext1", "overlay2", "text", 0.65],
  ];

  /** Minimum contrast against every background: 4.5 for text, 3 for accents. */
  const READABLE = {
    text: 4.5, subtext0: 4.5, subtext1: 4.5, red: 4.5,
    green: 3, yellow: 3, peach: 3, blue: 3, mauve: 3, teal: 3, lavender: 3,
  };

  const hexToRgb = (hex) => {
    const value = parseInt(hex.slice(1), 16);
    return [(value >> 16) & 255, (value >> 8) & 255, value & 255];
  };
  const rgbToHex = (rgb) => `#${rgb.map((part) => Math.round(part).toString(16).padStart(2, "0")).join("")}`;
  const mixHex = (a, b, share) => {
    const x = hexToRgb(a);
    const y = hexToRgb(b);
    return rgbToHex(x.map((part, index) => part + (y[index] - part) * share));
  };
  const luminance = (hex) => {
    const [r, g, b] = hexToRgb(hex).map((part) => {
      const value = part / 255;
      return value <= 0.03928 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const contrast = (a, b) => {
    const [high, low] = [luminance(a), luminance(b)].sort((x, y) => y - x);
    return (high + 0.05) / (low + 0.05);
  };

  const resolved = new Map();
  const adjustments = new Map();

  /** The theme's full palette with every slot filled and readable. */
  function palette(theme) {
    if (resolved.has(theme.id)) return resolved.get(theme.id);
    const out = {};
    const value = (ref) => (ref.startsWith("#") ? ref : out[ref]);
    const fill = (slot, spec) => {
      if (typeof spec === "string") out[slot] = value(spec);
      else out[slot] = mixHex(value(spec[0]), value(spec[1]), spec[2]);
    };
    // Plain colours first, then mixes (which may name them).
    for (const [slot, spec] of Object.entries(theme.p)) if (typeof spec === "string") fill(slot, spec);
    for (const [slot, spec] of Object.entries(theme.p)) if (typeof spec !== "string") fill(slot, spec);
    for (const [slot, a, b, share] of DERIVED) if (!out[slot]) fill(slot, [a, b, share]);

    const changed = [];
    const backgrounds = [out.base, out.mantle, out.crust];
    const worst = (hex) => Math.min(...backgrounds.map((bg) => contrast(hex, bg)));
    const toward = theme.scheme === "dark" ? "#ffffff" : "#000000";
    for (const [slot, minimum] of Object.entries(READABLE)) {
      const original = out[slot];
      let hex = original;
      // Lighter on dark themes, darker on light ones: the hue stays, so the
      // red that marks bad values is still red.
      for (let step = 1; worst(hex) < minimum && step <= 40; step += 1) {
        hex = mixHex(original, toward, step * 0.025);
      }
      if (hex !== original) {
        out[slot] = hex;
        changed.push({ slot, from: original, to: hex, contrast: Number(worst(hex).toFixed(2)) });
      }
    }
    adjustments.set(theme.id, changed);
    resolved.set(theme.id, out);
    return out;
  }

  function stored() {
    try {
      return localStorage.getItem(STORAGE_KEY) || "auto";
    } catch {
      return "auto";
    }
  }

  const prefersLight = window.matchMedia ? window.matchMedia("(prefers-color-scheme: light)") : null;

  function effective(choice) {
    if (choice === "auto") return prefersLight && prefersLight.matches ? DEFAULT_LIGHT : DEFAULT_DARK;
    return THEMES.some((theme) => theme.id === choice) ? choice : DEFAULT_DARK;
  }

  function apply(choice) {
    const theme = THEMES.find((item) => item.id === effective(choice));
    const p = palette(theme);
    const accent = p[theme.accent || "lavender"];
    const accentStrong = p[theme.accentStrong || "mauve"];
    const onAccent = [p.crust, p.base, p.text, "#ffffff", "#000000"]
      .sort((a, b) => contrast(b, accent) - contrast(a, accent))[0];
    const vars = {
      ...p,
      bg: p.base, panel: p.mantle, "panel-2": p.crust, border: p.surface0,
      muted: p.subtext0, amber: p.yellow, purple: p.mauve,
      accent, "accent-strong": accentStrong, "on-accent": onAccent,
      glow: theme.glow || mixHex(p.base, accentStrong, theme.scheme === "dark" ? 0.12 : 0.18),
    };
    const root = document.documentElement;
    for (const [name, hex] of Object.entries(vars)) root.style.setProperty(`--${name}`, hex);
    root.style.colorScheme = theme.scheme;
    root.dataset.theme = theme.id;
    root.dataset.scheme = theme.scheme;
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", p.base);
    return theme;
  }

  let current = stored();
  apply(current);

  if (prefersLight) {
    prefersLight.addEventListener("change", () => {
      if (current !== "auto") return;
      apply(current);
      window.dispatchEvent(new CustomEvent("muxtastic-theme"));
    });
  }

  window.muxtasticThemes = {
    list: () => THEMES.map(({ id, name, scheme }) => ({ id, name, scheme })),
    current: () => current,
    effective: () => effective(current),
    set(choice) {
      current = choice === "auto" || THEMES.some((theme) => theme.id === choice) ? choice : "auto";
      try {
        localStorage.setItem(STORAGE_KEY, current);
      } catch {
        // Private windows may refuse storage; the choice lasts until reload.
      }
      apply(current);
      window.dispatchEvent(new CustomEvent("muxtastic-theme"));
    },
    /** Colours moved for readability, per theme (computes every theme). */
    report() {
      for (const theme of THEMES) palette(theme);
      return Object.fromEntries(THEMES.map((theme) => [theme.id, adjustments.get(theme.id)]));
    },
    /** Lowest contrast of a palette slot against the three backgrounds. */
    worstContrast(id, slot) {
      const p = palette(THEMES.find((theme) => theme.id === id));
      return Math.min(...[p.base, p.mantle, p.crust].map((bg) => contrast(p[slot], bg)));
    },
  };
})();
