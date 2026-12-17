/**
 * LogSentry Enterprise Login — Feedback Banner & Field Validation Component
 * Renders accessible global error/success alerts and inline field validation messages.
 */
(function (global) {
  "use strict";

  const namespace = (global.LogSentryAuth = global.LogSentryAuth || {});

  const STATUS_ICONS = {
    error: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" x2="12" y1="8" y2="12"/><line x1="12" x2="12.01" y1="16" y2="16"/></svg>`,
    success: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>`,
    info: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/></svg>`,
  };

  const INLINE_ERROR_ICON = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" x2="12" y1="8" y2="12"/><line x1="12" x2="12.01" y1="16" y2="16"/></svg>`;

  class FeedbackBanner {
    /**
     * @param {{ bannerEl: HTMLElement }} options
     */
    constructor({ bannerEl }) {
      this.bannerEl = bannerEl;
    }

    show(type, title, detail = "") {
      if (!this.bannerEl) return;

      const safeType = STATUS_ICONS[type] ? type : "info";
      this.bannerEl.className = `feedback-banner feedback-banner--${safeType}`;
      this.bannerEl.setAttribute("role", safeType === "error" ? "alert" : "status");
      this.bannerEl.setAttribute("aria-live", safeType === "error" ? "assertive" : "polite");

      this.bannerEl.innerHTML = "";

      const iconWrap = document.createElement("span");
      iconWrap.innerHTML = STATUS_ICONS[safeType];

      const content = document.createElement("div");
      content.className = "feedback-content";

      const titleEl = document.createElement("span");
      titleEl.className = "feedback-title";
      titleEl.textContent = title;
      content.appendChild(titleEl);

      if (detail) {
        const detailEl = document.createElement("span");
        detailEl.className = "feedback-detail";
        detailEl.textContent = detail;
        content.appendChild(detailEl);
      }

      this.bannerEl.appendChild(iconWrap.firstElementChild);
      this.bannerEl.appendChild(content);
      this.bannerEl.classList.remove("hidden");
    }

    hide() {
      if (!this.bannerEl) return;
      this.bannerEl.classList.add("hidden");
      this.bannerEl.innerHTML = "";
    }

    /**
     * Display or clear an inline validation error on a form field group.
     * @param {HTMLElement} groupEl
     * @param {HTMLElement} controlEl
     * @param {HTMLElement} errorEl
     * @param {string | null} message
     */
    static setFieldError(groupEl, controlEl, errorEl, message) {
      if (!groupEl || !controlEl || !errorEl) return;

      if (message) {
        groupEl.classList.add("has-error");
        controlEl.setAttribute("aria-invalid", "true");
        errorEl.innerHTML = `${INLINE_ERROR_ICON}<span></span>`;
        errorEl.querySelector("span").textContent = message;
        errorEl.classList.remove("hidden");
      } else {
        groupEl.classList.remove("has-error");
        controlEl.removeAttribute("aria-invalid");
        errorEl.innerHTML = "";
        errorEl.classList.add("hidden");
      }
    }
  }

  namespace.FeedbackBanner = FeedbackBanner;
})(window);
