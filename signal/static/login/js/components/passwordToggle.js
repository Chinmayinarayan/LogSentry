/**
 * LogSentry Enterprise Login — Password Visibility Toggle Component
 * Accessible show/hide password toggle with synchronized SVG icon and ARIA state.
 */
(function (global) {
  "use strict";

  const namespace = (global.LogSentryAuth = global.LogSentryAuth || {});

  const ICONS = {
    eye: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>`,
    eyeOff: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9.88 9.88a3 3 0 1 0 4.24 4.24"/><path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68"/><path d="M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61"/><line x1="2" x2="22" y1="2" y2="22"/></svg>`,
  };

  class PasswordToggle {
    /**
     * @param {{ inputEl: HTMLInputElement, buttonEl: HTMLButtonElement }} options
     */
    constructor({ inputEl, buttonEl }) {
      this.inputEl = inputEl;
      this.buttonEl = buttonEl;
      this.visible = false;
    }

    init() {
      if (!this.inputEl || !this.buttonEl) return;

      this._render();
      this.buttonEl.addEventListener("click", () => {
        this.visible = !this.visible;
        this.inputEl.type = this.visible ? "text" : "password";
        this._render();
      });
    }

    _render() {
      this.buttonEl.innerHTML = this.visible ? ICONS.eyeOff : ICONS.eye;
      this.buttonEl.setAttribute("aria-pressed", String(this.visible));
      this.buttonEl.setAttribute(
        "aria-label",
        this.visible ? "Hide password" : "Show password"
      );
      this.buttonEl.setAttribute(
        "title",
        this.visible ? "Hide password" : "Show password"
      );
    }
  }

  namespace.PasswordToggle = PasswordToggle;
})(window);
