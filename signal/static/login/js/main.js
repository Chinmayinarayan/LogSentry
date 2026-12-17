/**
 * LogSentry Enterprise Login — Application Controller
 * Wires modular AuthService and UI components to the login form,
 * handles loading states, Remember Me hydration, demo fill, and forgot-password dialog.
 */
(function (global) {
  "use strict";

  const { CONFIG, AuthService, ThemeManager, RoleSelector, PasswordToggle, FeedbackBanner } =
    global.LogSentryAuth;

  document.addEventListener("DOMContentLoaded", () => {
    const authService = new AuthService(CONFIG);

    // DOM References
    const loginCard = document.getElementById("loginCard");
    const loginForm = document.getElementById("loginForm");
    const roleSelect = document.getElementById("roleSelect");
    const identifierInput = document.getElementById("identifierInput");
    const passwordInput = document.getElementById("passwordInput");
    const rememberCheckbox = document.getElementById("rememberMe");
    const signInBtn = document.getElementById("signInBtn");
    const signInBtnText = document.getElementById("signInBtnText");
    const signInSpinner = document.getElementById("signInSpinner");

    const roleGroup = document.getElementById("roleGroup");
    const identifierGroup = document.getElementById("identifierGroup");
    const passwordGroup = document.getElementById("passwordGroup");

    const roleError = document.getElementById("roleError");
    const identifierError = document.getElementById("identifierError");
    const passwordError = document.getElementById("passwordError");

    // 1. Initialize Theme Manager (Light / Dark mode)
    const themeManager = new ThemeManager({
      toggleButton: document.getElementById("themeToggleBtn"),
      iconSlot: document.getElementById("themeToggleIcon"),
      labelSlot: document.getElementById("themeToggleLabel"),
      storageKey: CONFIG.storageKeys.theme,
    });
    themeManager.init();

    // 2. Initialize Feedback Banner
    const feedbackBanner = new FeedbackBanner({
      bannerEl: document.getElementById("feedbackBanner"),
    });

    // 3. Initialize Role Selector with dynamic role icon
    const roleSelector = new RoleSelector({
      selectEl: roleSelect,
      iconBoxEl: document.getElementById("roleIconBox"),
      hintBoxEl: document.getElementById("roleHintBox"),
      hintTextEl: document.getElementById("roleHintText"),
      hintTagEl: document.getElementById("roleHintTag"),
      rolesConfig: CONFIG.roles,
      onChange: () => {
        FeedbackBanner.setFieldError(roleGroup, roleSelect, roleError, null);
        feedbackBanner.hide();
      },
    });
    roleSelector.init();

    // 4. Initialize Show/Hide Password Toggle
    const passwordToggle = new PasswordToggle({
      inputEl: passwordInput,
      buttonEl: document.getElementById("passwordToggleBtn"),
    });
    passwordToggle.init();

    // 5. Restore Remember-Me preference if saved
    const remembered = authService.loadRememberPreference();
    if (remembered) {
      identifierInput.value = remembered.identifier || "";
      if (remembered.role) {
        roleSelector.setRole(remembered.role);
      }
      rememberCheckbox.checked = true;
    }

    // Clear field errors interactively as user types
    identifierInput.addEventListener("input", () => {
      FeedbackBanner.setFieldError(identifierGroup, identifierInput, identifierError, null);
      feedbackBanner.hide();
    });

    passwordInput.addEventListener("input", () => {
      FeedbackBanner.setFieldError(passwordGroup, passwordInput, passwordError, null);
      feedbackBanner.hide();
    });

    // Helper: Toggle loading animation on Sign In button
    function setLoadingState(isLoading) {
      signInBtn.disabled = isLoading;
      signInBtn.setAttribute("aria-busy", String(isLoading));
      signInSpinner.classList.toggle("hidden", !isLoading);
      signInBtnText.textContent = isLoading ? "Authenticating..." : "Sign In";
    }

    // Helper: Trigger subtle shake feedback on auth failure
    function triggerErrorShake() {
      loginCard.classList.remove("shake");
      void loginCard.offsetWidth;
      loginCard.classList.add("shake");
    }

    // 6. Handle Login Form Submission
    loginForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      feedbackBanner.hide();

      const payload = {
        role: roleSelector.getSelectedRole(),
        identifier: identifierInput.value,
        password: passwordInput.value,
        rememberMe: rememberCheckbox.checked,
      };

      const validation = authService.validateCredentials(payload);

      FeedbackBanner.setFieldError(
        roleGroup,
        roleSelect,
        roleError,
        validation.errors.role || null
      );
      FeedbackBanner.setFieldError(
        identifierGroup,
        identifierInput,
        identifierError,
        validation.errors.identifier || null
      );
      FeedbackBanner.setFieldError(
        passwordGroup,
        passwordInput,
        passwordError,
        validation.errors.password || null
      );

      if (!validation.valid) {
        // Focus first invalid field for keyboard & screen-reader accessibility
        if (validation.errors.role) roleSelect.focus();
        else if (validation.errors.identifier) identifierInput.focus();
        else if (validation.errors.password) passwordInput.focus();
        triggerErrorShake();
        return;
      }

      setLoadingState(true);

      const result = await authService.authenticate(payload);

      if (!result.ok) {
        setLoadingState(false);
        feedbackBanner.show("error", "Authentication Failed", result.error);
        triggerErrorShake();
        return;
      }

      // Success feedback + Role-based dashboard redirect
      const roleLabel = CONFIG.roles[result.user.role]?.label || result.user.role;
      feedbackBanner.show(
        "success",
        `Welcome, ${result.user.displayName || result.user.username} (${roleLabel})`,
        `Verified access. Redirecting to ${result.dashboardName}...`
      );
      signInBtnText.textContent = "Redirecting...";

      global.setTimeout(() => {
        if (global.location.protocol === "file:") {
          // Safe fallback when opened directly from local filesystem without Flask server
          setLoadingState(false);
          feedbackBanner.show(
            "info",
            `Mock Redirect Ready: ${result.dashboardName}`,
            `Target route '${result.redirectUrl}' will open automatically when served via Flask (http://localhost:5050/static/login/index.html).`
          );
        } else {
          global.location.assign(result.redirectUrl);
        }
      }, CONFIG.redirectDelayMs);
    });

    // 7. Collapsible Demo Credentials Drawer (disabled in production mode)
    const demoDrawer = document.getElementById("demoDrawer");
    const demoToggleBtn = document.getElementById("demoToggleBtn");
    const demoListEl = document.getElementById("demoList");
    if (
      demoDrawer &&
      demoToggleBtn &&
      demoListEl &&
      CONFIG.showDemoCredentials === true &&
      Array.isArray(CONFIG.mockUsers) &&
      CONFIG.mockUsers.length > 0
    ) {
      demoDrawer.classList.remove("hidden");
      demoListEl.innerHTML = "";
      CONFIG.mockUsers.forEach((account) => {
        const item = document.createElement("div");
        item.className = "demo-item";

        const info = document.createElement("div");
        info.className = "demo-item-info";

        const roleSpan = document.createElement("span");
        roleSpan.className = "demo-item-role";
        roleSpan.textContent = CONFIG.roles[account.role]?.label || account.role;

        const credsSpan = document.createElement("span");
        credsSpan.className = "demo-item-creds";
        credsSpan.textContent = `${account.username} / ${account.password}`;

        info.appendChild(roleSpan);
        info.appendChild(credsSpan);

        const fillBtn = document.createElement("button");
        fillBtn.type = "button";
        fillBtn.className = "demo-fill-btn";
        fillBtn.textContent = "Use";
        fillBtn.addEventListener("click", () => {
          roleSelector.setRole(account.role);
          identifierInput.value = account.username;
          passwordInput.value = account.password;

          FeedbackBanner.setFieldError(roleGroup, roleSelect, roleError, null);
          FeedbackBanner.setFieldError(identifierGroup, identifierInput, identifierError, null);
          FeedbackBanner.setFieldError(passwordGroup, passwordInput, passwordError, null);
          feedbackBanner.hide();
          signInBtn.focus();
        });

        item.appendChild(info);
        item.appendChild(fillBtn);
        demoListEl.appendChild(item);
      });

      demoToggleBtn.addEventListener("click", () => {
        const expanded = demoToggleBtn.getAttribute("aria-expanded") === "true";
        demoToggleBtn.setAttribute("aria-expanded", String(!expanded));
        demoListEl.classList.toggle("hidden", expanded);
      });
    }

    // 8. Accessible Forgot Password Modal
    const forgotBtn = document.getElementById("forgotPasswordBtn");
    const forgotModal = document.getElementById("forgotPasswordModal");
    const closeModalBtns = document.querySelectorAll("[data-close-forgot-modal]");
    let lastFocusedEl = null;

    function openForgotModal() {
      if (!forgotModal) return;
      lastFocusedEl = document.activeElement;
      forgotModal.classList.remove("hidden");
      const closeBtn = forgotModal.querySelector(".modal-close");
      if (closeBtn) closeBtn.focus();
    }

    function closeForgotModal() {
      if (!forgotModal) return;
      forgotModal.classList.add("hidden");
      if (lastFocusedEl && typeof lastFocusedEl.focus === "function") {
        lastFocusedEl.focus();
      }
    }

    if (forgotBtn && forgotModal) {
      forgotBtn.addEventListener("click", openForgotModal);
      closeModalBtns.forEach((btn) => btn.addEventListener("click", closeForgotModal));
      forgotModal.addEventListener("click", (e) => {
        if (e.target === forgotModal) closeForgotModal();
      });
      document.addEventListener("keydown", (e) => {
        if (e.key === "Escape" && !forgotModal.classList.contains("hidden")) {
          closeForgotModal();
        }
      });
    }
  });
})(window);
