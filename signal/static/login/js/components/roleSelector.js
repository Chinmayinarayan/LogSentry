/**
 * LogSentry Enterprise Login — Role Selector Component
 * Renders a role-specific icon beside the selected role dropdown,
 * animates transitions, and updates the contextual RBAC scope hint.
 */
(function (global) {
  "use strict";

  const namespace = (global.LogSentryAuth = global.LogSentryAuth || {});

  const ROLE_ICONS = {
    DEFAULT: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>`,
    ADMIN: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10"/><path d="m9 12 2 2 4-4"/></svg>`,
    OPERATOR: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="4 17 10 11 4 5"/><line x1="12" x2="20" y1="19" y2="19"/></svg>`,
    VIEWER: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>`,
  };

  class RoleSelector {
    /**
     * @param {{ selectEl: HTMLSelectElement, iconBoxEl: HTMLElement, hintBoxEl: HTMLElement, hintTextEl: HTMLElement, hintTagEl: HTMLElement, rolesConfig: object, onChange?: Function }} options
     */
    constructor({ selectEl, iconBoxEl, hintBoxEl, hintTextEl, hintTagEl, rolesConfig, onChange }) {
      this.selectEl = selectEl;
      this.iconBoxEl = iconBoxEl;
      this.hintBoxEl = hintBoxEl;
      this.hintTextEl = hintTextEl;
      this.hintTagEl = hintTagEl;
      this.rolesConfig = rolesConfig;
      this.onChange = onChange;
    }

    init() {
      if (!this.selectEl) return;

      this.selectEl.addEventListener("change", () => {
        this.syncUI(true);
        if (typeof this.onChange === "function") {
          this.onChange(this.getSelectedRole());
        }
      });

      this.syncUI(false);
    }

    getSelectedRole() {
      return (this.selectEl?.value || "").trim().toUpperCase();
    }

    setRole(roleId) {
      if (!this.selectEl) return;
      const normalized = (roleId || "").trim().toUpperCase();
      this.selectEl.value = this.rolesConfig[normalized] ? normalized : "";
      this.syncUI(true);
    }

    syncUI(animate = false) {
      const roleKey = this.getSelectedRole();
      const roleMeta = this.rolesConfig[roleKey];

      if (this.iconBoxEl) {
        const iconSvg = ROLE_ICONS[roleKey] || ROLE_ICONS.DEFAULT;
        this.iconBoxEl.innerHTML = iconSvg;
        this.iconBoxEl.setAttribute("data-role", roleKey || "NONE");
        this.iconBoxEl.setAttribute(
          "title",
          roleMeta ? `${roleMeta.label} Role Selected` : "Select an access role"
        );

        if (animate) {
          this.iconBoxEl.classList.remove("role-pulse");
          void this.iconBoxEl.offsetWidth; // trigger reflow for clean animation replay
          this.iconBoxEl.classList.add("role-pulse");
        }
      }

      if (this.hintBoxEl && this.hintTextEl && this.hintTagEl) {
        if (roleMeta) {
          this.hintTextEl.textContent = roleMeta.description;
          this.hintTagEl.textContent = roleMeta.badgeText;
          this.hintBoxEl.classList.remove("hidden");
        } else {
          this.hintBoxEl.classList.add("hidden");
        }
      }
    }
  }

  namespace.RoleSelector = RoleSelector;
})(window);
