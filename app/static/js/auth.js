(function () {
  "use strict";

  function getCsrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") : "";
  }

  function showAlert(boxId, message, type) {
    var box = document.getElementById(boxId);
    if (!box) return;
    box.className = "alert " + (type === "success" ? "alert-success" : "alert-error");
    box.textContent = message;
    box.style.display = "block";
    if (box.scrollIntoView) {
      box.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  }

  function hideAlert(boxId) {
    var box = document.getElementById(boxId);
    if (box) box.style.display = "none";
  }

  function setButtonLoading(btn, isLoading, idleText) {
    if (!btn) return;
    btn.disabled = isLoading;
    if (isLoading) {
      btn.dataset.idleText = btn.textContent;
      btn.textContent = "Please wait...";
    } else {
      btn.textContent = idleText || btn.dataset.idleText || btn.textContent;
    }
  }

  // Password show/hide toggles (delegated so clicks on nested text/icons always work)
  var EYE_OPEN_SVG = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';
  var EYE_OFF_SVG = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>';

  document.addEventListener("click", function (e) {
    var btn = e.target.closest("[data-toggle-password]");
    if (!btn) return;
    var targetId = btn.getAttribute("data-toggle-password");
    var input = document.getElementById(targetId);
    if (!input) return;
    var showing = input.type === "text";
    input.type = showing ? "password" : "text";
    if (btn.classList.contains("toggle-password-icon")) {
      btn.innerHTML = showing ? EYE_OPEN_SVG : EYE_OFF_SVG;
      btn.setAttribute("aria-label", showing ? "Show password" : "Hide password");
    } else {
      btn.textContent = showing ? "Show" : "Hide";
    }
  });

  // Intro Splash -> Centered Auth Portal Transition + Role/Tab Switching
  var portalRoot = document.querySelector(".auth-unified, .auth-split");
  var introScreen = document.getElementById("auth-intro-screen");
  var viewOrgSetup = document.getElementById("view-org-setup");
  var viewUser = document.getElementById("view-user-portal");
  var orgSetupTopBtn = document.getElementById("choose-org-setup-btn");
  var topOrgBtnLabel = document.getElementById("top-org-btn-label");
  var userPortalTitle = document.getElementById("user-portal-title");
  var userPortalSubtitle = document.getElementById("user-portal-subtitle");

  function openAuthPortal() {
    if (!portalRoot) return;
    portalRoot.classList.remove("intro-active");
    portalRoot.classList.add("portal-ready");
    if (introScreen) {
      setTimeout(function () {
        introScreen.style.display = "none";
      }, 450);
    }
  }

  var introTimer = null;
  if (portalRoot && portalRoot.getAttribute("data-skip-intro") !== "1") {
    var reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    introTimer = setTimeout(openAuthPortal, reducedMotion ? 200 : 1550);
  } else if (portalRoot) {
    openAuthPortal();
  }

  var unifiedLoginForm = document.getElementById("unified-login-form");
  var registerForm = document.getElementById("register-form");
  var adminSetupForm = document.getElementById("admin-setup-form");

  function setPortalMode(mode) {
    if (!viewUser && !viewOrgSetup) return;
    if (viewOrgSetup) viewOrgSetup.style.display = "none";
    if (viewUser) viewUser.style.display = "none";

    var isOrg = mode === "org_setup";
    if (orgSetupTopBtn) {
      orgSetupTopBtn.classList.toggle("is-active", isOrg);
      orgSetupTopBtn.setAttribute("data-top-action", isOrg ? "signin" : "org_setup");
    }
    if (topOrgBtnLabel) {
      topOrgBtnLabel.textContent = isOrg ? "Sign in" : "Create organisation";
    }

    if (isOrg) {
      if (viewOrgSetup) viewOrgSetup.style.display = "block";
    } else {
      if (viewUser) viewUser.style.display = "block";
      switchAuthAction(mode === "personal_register" ? "register" : "signin");
    }
  }

  function switchAuthAction(action) {
    var isSignin = action === "signin";
    if (unifiedLoginForm) unifiedLoginForm.style.display = isSignin ? "block" : "none";
    if (registerForm) registerForm.style.display = isSignin ? "none" : "block";
    if (userPortalTitle) {
      userPortalTitle.textContent = isSignin ? "Sign in to TrustVault" : "Create your account";
    }
    if (userPortalSubtitle) {
      userPortalSubtitle.textContent = isSignin
        ? "Enter your credentials to access your vault."
        : "Register with your email and verify via OTP.";
    }
  }

  if (portalRoot) {
    setPortalMode(portalRoot.getAttribute("data-initial-mode") || "signin");
    document.addEventListener("click", function (e) {
      if (e.target.closest("#skip-intro-btn") || (introScreen && e.target.closest("#auth-intro-screen"))) {
        if (introTimer) clearTimeout(introTimer);
        openAuthPortal();
        return;
      }
      var topBtn = e.target.closest("#choose-org-setup-btn");
      if (topBtn) {
        hideAlert("auth-alert-box");
        var action = topBtn.getAttribute("data-top-action") || "org_setup";
        setPortalMode(action);
        return;
      }
      if (e.target.closest("#choose-user-btn") || e.target.closest("#go-to-org-login-btn") || e.target.closest(".js-back-to-select")) {
        hideAlert("auth-alert-box");
        setPortalMode("signin");
        return;
      }
      if (e.target.closest("#subtab-signin")) {
        hideAlert("auth-alert-box");
        switchAuthAction("signin");
        return;
      }
      if (e.target.closest("#subtab-register")) {
        hideAlert("auth-alert-box");
        switchAuthAction("register");
      }
    });
  }

  async function submitJsonAuth(url, payload, btn, alertId) {
    setButtonLoading(btn, true);
    hideAlert(alertId);
    try {
      var res = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Accept": "application/json",
          "X-CSRF-Token": getCsrfToken()
        },
        credentials: "same-origin",
        body: JSON.stringify(payload)
      });
      var contentType = res.headers.get("content-type") || "";
      var data = contentType.indexOf("application/json") !== -1 ? await res.json() : null;
      if (!res.ok) {
        if (data && data.requires_verification && data.redirect_to) {
          window.location.href = data.redirect_to;
          return;
        }
        throw new Error((data && data.error) || ("Service unavailable (" + res.status + "). Please try again."));
      }
      if (data && data.redirect_to) {
        window.location.href = data.redirect_to;
      } else {
        setButtonLoading(btn, false);
      }
    } catch (err) {
      showAlert(alertId, err.message, "error");
      setButtonLoading(btn, false);
    }
  }

  if (unifiedLoginForm) {
    unifiedLoginForm.addEventListener("submit", function (e) {
      e.preventDefault();
      var rem = unifiedLoginForm.querySelector('input[name="remember_me"]');
      submitJsonAuth(
        "/login",
        {
          portal: "unified",
          identifier: document.getElementById("login-identifier").value,
          password: document.getElementById("login-password").value,
          remember_me: rem ? rem.checked : false
        },
        unifiedLoginForm.querySelector('button[type="submit"]'),
        "auth-alert-box"
      );
    });
  }

  function validateStrongPassword(pw, confirmPw) {
    var errors = [];
    if (pw.length < 10) errors.push("Password must be at least 10 characters.");
    if (!/[A-Z]/.test(pw) || !/[a-z]/.test(pw) || !/[0-9]/.test(pw) || !/[^A-Za-z0-9]/.test(pw)) {
      errors.push("Password must contain uppercase, lowercase, a digit, and a symbol.");
    }
    if (pw !== confirmPw) errors.push("Passwords do not match.");
    return errors;
  }

  if (adminSetupForm) {
    adminSetupForm.addEventListener("submit", function (e) {
      e.preventDefault();
      var pw = document.getElementById("adm-password").value;
      var confirmPw = document.getElementById("adm-confirm").value;
      var errors = validateStrongPassword(pw, confirmPw);
      if (errors.length > 0) {
        showAlert("auth-alert-box", errors.join(" "), "error");
        return;
      }
      submitJsonAuth(
        "/api/auth/admin-register",
        {
          organisation_name: document.getElementById("adm-org-name").value,
          organisation_code: document.getElementById("adm-org-code").value,
          name: document.getElementById("adm-name").value,
          username: document.getElementById("adm-username").value,
          email: document.getElementById("adm-email").value,
          password: pw,
          confirm_password: confirmPw
        },
        document.getElementById("admin-setup-btn"),
        "auth-alert-box"
      );
    });
  }

  if (registerForm) {
    registerForm.addEventListener("submit", function (e) {
      e.preventDefault();
      var pw = document.getElementById("reg-password").value;
      var confirmPw = document.getElementById("reg-confirm-password").value;
      var errors = validateStrongPassword(pw, confirmPw);

      if (errors.length > 0) {
        showAlert("auth-alert-box", errors.join(" "), "error");
        return;
      }

      submitJsonAuth(
        "/register",
        {
          name: document.getElementById("reg-name").value,
          email: document.getElementById("reg-email").value,
          password: pw,
          confirm_password: confirmPw
        },
        document.getElementById("register-submit-btn"),
        "auth-alert-box"
      );
    });
  }

  // Mandatory First-Login Password Change
  var forcePwForm = document.getElementById("force-pw-form");
  if (forcePwForm) {
    forcePwForm.addEventListener("submit", function (e) {
      e.preventDefault();
      submitJsonAuth(
        "/api/auth/change-required-password",
        {
          current_password: document.getElementById("current_password").value,
          new_password: document.getElementById("new_password").value,
          confirm_password: document.getElementById("confirm_password").value
        },
        document.getElementById("force-pw-btn"),
        "force-pw-feedback"
      );
    });
  }

  // Forgot Password / Recovery Flows
  var recoveryRoot = document.querySelector("[data-recovery-mode]");
  if (recoveryRoot) {
    var recTabs = {
      personal: { btn: document.getElementById("rec-tab-personal"), panel: document.getElementById("rec-panel-personal") },
      organisation: { btn: document.getElementById("rec-tab-org"), panel: document.getElementById("rec-panel-org") },
      admin: { btn: document.getElementById("rec-tab-admin"), panel: document.getElementById("rec-panel-admin") }
    };

    function switchRecovery(mode) {
      var target = recTabs[mode] ? mode : "personal";
      Object.keys(recTabs).forEach(function (k) {
        recTabs[k].btn.classList.toggle("active", k === target);
        recTabs[k].panel.style.display = k === target ? "block" : "none";
      });
      hideAlert("recovery-feedback");
    }

    switchRecovery(recoveryRoot.getAttribute("data-recovery-mode"));
    Object.keys(recTabs).forEach(function (k) {
      recTabs[k].btn.addEventListener("click", function () { switchRecovery(k); });
    });

    var pForgotForm = document.getElementById("personal-forgot-form");
    var pResetConfirmForm = document.getElementById("personal-reset-confirm-form");
    if (pForgotForm) {
      pForgotForm.addEventListener("submit", async function (e) {
        e.preventDefault();
        var btn = document.getElementById("rec-send-otp-btn");
        setButtonLoading(btn, true);
        hideAlert("recovery-feedback");
        try {
          var res = await fetch("/api/auth/forgot-password", {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-CSRF-Token": getCsrfToken() },
            body: JSON.stringify({ email: document.getElementById("rec-email").value })
          });
          var data = await res.json();
          if (!res.ok) throw new Error(data.error || "Unable to send code.");
          showAlert("recovery-feedback", data.message, "success");
          pResetConfirmForm.style.display = "block";
        } catch (err) {
          showAlert("recovery-feedback", err.message, "error");
        } finally {
          setButtonLoading(btn, false);
        }
      });
    }

    if (pResetConfirmForm) {
      pResetConfirmForm.addEventListener("submit", function (e) {
        e.preventDefault();
        submitJsonAuth(
          "/api/auth/reset-password",
          {
            email: document.getElementById("rec-email").value,
            otp: document.getElementById("rec-otp").value,
            new_password: document.getElementById("rec-new-pw").value,
            confirm_password: document.getElementById("rec-confirm-pw").value
          },
          document.getElementById("rec-confirm-btn"),
          "recovery-feedback"
        );
      });
    }

    var orgAssistForm = document.getElementById("org-assist-form");
    if (orgAssistForm) {
      orgAssistForm.addEventListener("submit", async function (e) {
        e.preventDefault();
        var btn = document.getElementById("org-assist-btn");
        setButtonLoading(btn, true);
        try {
          var res = await fetch("/api/auth/org-forgot-password", {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-CSRF-Token": getCsrfToken() },
            body: JSON.stringify({
              username: document.getElementById("org-rec-username").value,
              reason: document.getElementById("org-rec-reason").value
            })
          });
          var data = await res.json();
          if (!res.ok) throw new Error(data.error || "Request failed.");
          showAlert("recovery-feedback", data.message, "success");
        } catch (err) {
          showAlert("recovery-feedback", err.message, "error");
        } finally {
          setButtonLoading(btn, false);
        }
      });
    }

    var admForgotForm = document.getElementById("admin-forgot-form");
    var admRecoverForm = document.getElementById("admin-recover-form");
    if (admForgotForm) {
      admForgotForm.addEventListener("submit", async function (e) {
        e.preventDefault();
        var btn = document.getElementById("adm-send-otp-btn");
        setButtonLoading(btn, true);
        hideAlert("recovery-feedback");
        try {
          var res = await fetch("/api/auth/admin-forgot-password", {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-CSRF-Token": getCsrfToken() },
            body: JSON.stringify({ email: document.getElementById("adm-rec-email").value })
          });
          var data = await res.json();
          if (!res.ok) throw new Error(data.error || "Unable to send code.");
          showAlert("recovery-feedback", data.message, "success");
          if (admRecoverForm) admRecoverForm.style.display = "block";
        } catch (err) {
          showAlert("recovery-feedback", err.message, "error");
        } finally {
          setButtonLoading(btn, false);
        }
      });
    }

    if (admRecoverForm) {
      admRecoverForm.addEventListener("submit", function (e) {
        e.preventDefault();
        submitJsonAuth(
          "/api/auth/admin-recover",
          {
            email: document.getElementById("adm-rec-email").value,
            otp: document.getElementById("adm-rec-otp").value,
            new_password: document.getElementById("adm-rec-pw").value,
            confirm_password: document.getElementById("adm-rec-confirm").value
          },
          document.getElementById("adm-rec-btn"),
          "recovery-feedback"
        );
      });
    }
  }
})();
