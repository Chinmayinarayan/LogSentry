# LogSentry Enterprise Login Page — Integration Guide

This login module is a **pure front-end addition** placed inside Flask's pre-configured static directory (`signal/static/login/`). No existing backend code, routes, database tables, or dashboard files were modified.

---

## 1. Folder Structure

```text
signal/static/login/
├── index.html                  # Responsive, accessible login UI
├── INTEGRATION.md              # This integration & customization guide
├── css/
│   ├── variables.css           # Light & Dark mode design tokens
│   ├── base.css                # Layout, backdrop, focus rings, reduced motion
│   └── components.css          # Login card, role selector, alerts, modal, animations
└── js/
    ├── config/
    │   └── authConfig.js       # Roles, mock accounts, storage keys, redirect routes
    ├── services/
    │   └── authService.js      # Validation, mock auth, Remember-Me, optional API adapter
    ├── components/
    │   ├── themeManager.js     # Light/Dark mode switcher + localStorage persistence
    │   ├── roleSelector.js     # Role dropdown + dynamic role icon & scope hint
    │   ├── passwordToggle.js   # Accessible show/hide password toggle
    │   └── feedbackBanner.js   # Alert banners + inline field validation errors
    └── main.js                 # Application controller
```

---

## 2. Accessing the Login Page Immediately (Zero Backend Changes)

Because `signal_app.py` already configures `static_folder="signal/static"`, Flask automatically serves the login page at `/static/login/index.html`.

1. Start the existing LogSentry application:
   ```bash
   py app.py
   ```
2. Open in your browser:
   ```text
   http://localhost:5050/static/login/index.html
   ```
3. You can also open `signal/static/login/index.html` directly in any browser for front-end UI demos (uses `defer` scripts with zero external CDN or CORS dependencies).

---

## 3. Mock Authentication & Role Redirects

Default credentials configured in `js/config/authConfig.js` (matching LogSentry's seeded users):

| Role | Username | Email Alias | Password | Default Redirect Target |
| --- | --- | --- | --- | --- |
| **Admin** | `admin` | `admin@logsentry.io` | `adminpassword` | `/?role=admin` |
| **Operator** | `operator` | `operator@logsentry.io` | `operatorpassword` | `/?role=operator` |
| **Viewer** | `viewer` | `viewer@logsentry.io` | `viewerpassword` | `/?role=viewer` |

### Customizing Dashboard Redirect URLs
If you later add dedicated per-role Flask routes (e.g. `/admin/dashboard`), update `roles.*.redirectUrl` inside `js/config/authConfig.js`:

```js
roles: {
  ADMIN:    { redirectUrl: "/admin/dashboard" },
  OPERATOR: { redirectUrl: "/operator/dashboard" },
  VIEWER:   { redirectUrl: "/viewer/dashboard" },
}
```

### Optional Live Backend Integration (`/api/login`)
`AuthService` already includes `_authenticateViaApi()` targeting LogSentry's existing `POST /api/login` endpoint. To switch from mock auth to live Flask session auth without modifying any backend code, change one line in `js/config/authConfig.js`:

```js
authMode: "api", // Change from "mock" to "api"
```
