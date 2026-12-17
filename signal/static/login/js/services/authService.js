/**
 * LogSentry Enterprise Login — Modular Authentication Service
 * Encapsulates input validation, mock RBAC credential verification,
 * Remember-Me preference storage, and role-based dashboard routing.
 */
(function (global) {
  "use strict";

  const namespace = (global.LogSentryAuth = global.LogSentryAuth || {});

  class AuthService {
    constructor(config) {
      this.config = config;
    }

    /**
     * Validate form fields before submitting authentication.
     * @param {{ role: string, identifier: string, password: string }} payload
     * @returns {{ valid: boolean, errors: Record<string, string> }}
     */
    validateCredentials({ role, identifier, password }) {
      const errors = {};
      const cleanRole = (role || "").trim().toUpperCase();
      const cleanId = (identifier || "").trim();
      const cleanPassword = password || "";

      if (!cleanRole || !this.config.roles[cleanRole]) {
        errors.role = "Please select your access role (Admin, Operator, or Viewer).";
      }

      if (!cleanId) {
        errors.identifier = "Username is required.";
      } else if (cleanId.length < 2) {
        errors.identifier = "Username must be at least 2 characters.";
      }

      if (!cleanPassword) {
        errors.password = "Password is required.";
      }

      return {
        valid: Object.keys(errors).length === 0,
        errors,
      };
    }

    /**
     * Authenticate against Flask /api/login (or mock directory if explicitly enabled).
     * @param {{ role: string, identifier: string, password: string, rememberMe: boolean }} payload
     * @returns {Promise<{ ok: boolean, user?: object, redirectUrl?: string, dashboardName?: string, error?: string }>}
     */
    async authenticate({ role, identifier, password, rememberMe }) {
      const normalizedRole = (role || "").trim().toUpperCase();
      const cleanUsername = (identifier || "").trim();

      if (this.config.authMode === "mock") {
        return this._authenticateMock({
          role: normalizedRole,
          identifier: cleanUsername.toLowerCase(),
          password,
          rememberMe,
        });
      }

      return this._authenticateViaApi({
        role: normalizedRole,
        identifier: cleanUsername,
        password,
        rememberMe,
      });
    }

    async _authenticateMock({ role, identifier, password, rememberMe }) {
      // Simulate realistic enterprise auth latency for loading feedback
      await new Promise((resolve) => setTimeout(resolve, this.config.mockLatencyMs));

      const matchedAccount = this.config.mockUsers.find(
        (u) =>
          u.username.toLowerCase() === identifier ||
          u.email.toLowerCase() === identifier
      );

      if (!matchedAccount || matchedAccount.password !== password) {
        return {
          ok: false,
          error: "Invalid username/email or password. Please verify your credentials and try again.",
        };
      }

      if (matchedAccount.role !== role) {
        const expectedLabel = this.config.roles[matchedAccount.role]?.label || matchedAccount.role;
        const selectedLabel = this.config.roles[role]?.label || role;
        return {
          ok: false,
          error: `Role mismatch: Account '${matchedAccount.username}' is assigned '${expectedLabel}', not '${selectedLabel}'.`,
        };
      }

      const roleMeta = this.config.roles[role];
      const sessionUser = {
        username: matchedAccount.username,
        email: matchedAccount.email,
        displayName: matchedAccount.displayName,
        role: matchedAccount.role,
        authenticatedAt: new Date().toISOString(),
      };

      this._persistSession(sessionUser);
      this.saveRememberPreference(rememberMe, matchedAccount.username, matchedAccount.role);

      return {
        ok: true,
        user: sessionUser,
        redirectUrl: roleMeta.redirectUrl,
        dashboardName: roleMeta.dashboardName,
      };
    }

    /**
     * Live Flask session authentication via POST /api/login.
     * Clears any server session if a role mismatch occurs.
     */
    async _authenticateViaApi({ role, identifier, password, rememberMe }) {
      try {
        const response = await fetch(this.config.apiEndpoints.login, {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username: identifier, password, role }),
        });

        const data = await response.json().catch(() => ({}));
        if (!response.ok) {
          return {
            ok: false,
            error: data.error || "Authentication failed. Please verify your credentials.",
          };
        }

        const actualRole = (data.user?.role || "").toUpperCase();
        if (actualRole !== role) {
          // Ensure no active Flask session remains after a client-detected role mismatch
          try {
            await fetch(this.config.apiEndpoints.logout || "/api/logout", {
              method: "POST",
              credentials: "same-origin",
            });
          } catch (_logoutErr) {
            // Best-effort server session cleanup
          }
          const expectedLabel = this.config.roles[actualRole]?.label || actualRole;
          const selectedLabel = this.config.roles[role]?.label || role;
          return {
            ok: false,
            error: `Role mismatch: Account '${data.user?.username || identifier}' is assigned '${expectedLabel}', not '${selectedLabel}'.`,
          };
        }

        const roleMeta = this.config.roles[role];
        this.saveRememberPreference(rememberMe, data.user?.username || identifier, role);

        return {
          ok: true,
          user: data.user,
          redirectUrl: roleMeta.redirectUrl,
          dashboardName: roleMeta.dashboardName,
        };
      } catch (_err) {
        return {
          ok: false,
          error: "Unable to reach authentication server. Please check your connection.",
        };
      }
    }

    /**
     * Save or clear Remember-Me preference (username + role only; never passwords).
     */
    saveRememberPreference(rememberMe, identifier, role) {
      try {
        const key = this.config.storageKeys.remembered;
        if (rememberMe) {
          global.localStorage.setItem(
            key,
            JSON.stringify({ identifier, role })
          );
        } else {
          global.localStorage.removeItem(key);
        }
      } catch (_err) {
        // Ignore storage errors in restricted browser contexts
      }
    }

    /**
     * Load previously remembered username & role preference.
     * @returns {{ identifier: string, role: string } | null}
     */
    loadRememberPreference() {
      try {
        const raw = global.localStorage.getItem(this.config.storageKeys.remembered);
        if (!raw) return null;
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed.identifier === "string") {
          return parsed;
        }
      } catch (_err) {
        return null;
      }
      return null;
    }

    _persistSession(user) {
      try {
        global.sessionStorage.setItem(
          this.config.storageKeys.session,
          JSON.stringify(user)
        );
      } catch (_err) {
        // Ignore storage errors in restricted contexts
      }
    }
  }

  namespace.AuthService = AuthService;
})(window);
