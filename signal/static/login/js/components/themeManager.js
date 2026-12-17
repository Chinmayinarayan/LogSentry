/**
 * LogSentry Enterprise Login — Theme Manager Component
 * Handles Light/Dark mode switching, OS preference detection,
 * persistence in localStorage, and accessible toggle button state.
 */
(function (global) {
  "use strict";

  const namespace = (global.LogSentryAuth = global.LogSentryAuth || {});

  const ICONS = {
    sun: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg>`,
    moon: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>`,
  };

  class ThemeManager {
    /**
     * @param {{ toggleButton: HTMLElement, iconSlot: HTMLElement, labelSlot: HTMLElement, storageKey: string }} options
     */
    constructor({ toggleButton, iconSlot, labelSlot, storageKey }) {
      this.toggleButton = toggleButton;
      this.iconSlot = iconSlot;
      this.labelSlot = labelSlot;
      this.storageKey = storageKey;
      this.currentTheme = "light";
    }

    init() {
      const saved = this._readSavedTheme();
      const prefersDark =
        global.matchMedia && global.matchMedia("(prefers-color-scheme: dark)").matches;

      this.applyTheme(saved || (prefersDark ? "dark" : "light"), false);

      if (this.toggleButton) {
        this.toggleButton.addEventListener("click", () => {
          const next = this.currentTheme === "dark" ? "light" : "dark";
          this.applyTheme(next, true);
        });
      }
    }

    applyTheme(theme, persist = true) {
      this.currentTheme = theme === "dark" ? "dark" : "light";
      document.documentElement.setAttribute("data-theme", this.currentTheme);

      if (this.toggleButton) {
        const isDark = this.currentTheme === "dark";
        this.toggleButton.setAttribute("aria-pressed", String(isDark));
        this.toggleButton.setAttribute(
          "aria-label",
          isDark ? "Switch to light mode" : "Switch to dark mode"
        );
      }

      if (this.iconSlot) {
        this.iconSlot.innerHTML = this.currentTheme === "dark" ? ICONS.sun : ICONS.moon;
      }

      if (this.labelSlot) {
        this.labelSlot.textContent = this.currentTheme === "dark" ? "Light mode" : "Dark mode";
      }

      if (persist) {
        try {
          global.localStorage.setItem(this.storageKey, this.currentTheme);
        } catch (_err) {
          // Ignore storage unavailability
        }
      }
    }

    _readSavedTheme() {
      try {
        const val = global.localStorage.getItem(this.storageKey);
        return val === "dark" || val === "light" ? val : null;
      } catch (_err) {
        return null;
      }
    }
  }

  namespace.ThemeManager = ThemeManager;
})(window);
