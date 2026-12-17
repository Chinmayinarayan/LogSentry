/**
 * LogSentry Enterprise Login — Authentication & Role Configuration
 * Centralized, declarative configuration for RBAC roles, redirect targets,
 * mock credentials, and optional API endpoint bindings.
 */
(function (global) {
  "use strict";

  const namespace = (global.LogSentryAuth = global.LogSentryAuth || {});

  namespace.CONFIG = Object.freeze({
    appName: "LogSentry",
    systemTitle: "Enterprise RBAC Access Portal",
    authMode: "api", // Live Flask session authentication via /api/login
    showDemoCredentials: false, // Never expose demo credentials in production mode
    apiEndpoints: {
      login: "/api/login",
      logout: "/api/logout",
    },
    redirectDelayMs: 950,
    mockLatencyMs: 650,
    storageKeys: {
      theme: "logsentry_login_theme",
      remembered: "logsentry_login_remembered",
    },
    roles: {
      ADMIN: {
        id: "ADMIN",
        label: "Admin",
        dashboardName: "Admin Dashboard",
        badgeText: "Full Privileges",
        description: "Configure W/T thresholds, manage users, and reset state.",
        // Integrates seamlessly with existing Flask dashboard route without modifying routes
        redirectUrl: "/?role=admin",
      },
      OPERATOR: {
        id: "OPERATOR",
        label: "Operator",
        dashboardName: "Operator Dashboard",
        badgeText: "Operations",
        description: "Control live log tailing, ingest streams, and resolve alerts.",
        redirectUrl: "/?role=operator",
      },
      VIEWER: {
        id: "VIEWER",
        label: "Viewer",
        dashboardName: "Viewer Dashboard",
        badgeText: "Read-Only",
        description: "Monitor event timelines, alerts, and audit history.",
        redirectUrl: "/?role=viewer",
      },
    },
    mockUsers: [],
  });
})(window);
