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

  // Password show/hide toggles
  document.querySelectorAll("[data-toggle-password]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var targetId = btn.getAttribute("data-toggle-password");
      var input = document.getElementById(targetId);
      if (!input) return;
      var showing = input.type === "text";
      input.type = showing ? "password" : "text";
      btn.textContent = showing ? "Show" : "Hide";
    });
  });

  // Intro Splash -> Centered Auth Portal Transition + Role/Tab Switching
  var portalRoot = document.querySelector(".auth-unified, .auth-split");
  var introScreen = document.getElementById("auth-intro-screen");
  var skipIntroBtn = document.getElementById("skip-intro-btn");
  var viewSelect = document.getElementById("view-role-select");
  var viewAdmin = document.getElementById("view-admin-login");
  var viewUser = document.getElementById("view-user-portal");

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

  if (portalRoot && portalRoot.getAttribute("data-skip-intro") !== "1") {
    var reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var introTimer = setTimeout(openAuthPortal, reducedMotion ? 200 : 1550);
    if (skipIntroBtn) {
      skipIntroBtn.addEventListener("click", function () {
        clearTimeout(introTimer);
        openAuthPortal();
      });
    }
  } else if (portalRoot) {
    openAuthPortal();
  }

  var tabPersonal = document.getElementById("tab-personal");
  var tabOrg = document.getElementById("tab-organisation");
  var panelPersonal = document.getElementById("panel-personal");
  var panelOrg = document.getElementById("panel-organisation");

  var subSignin = document.getElementById("subtab-personal-signin");
  var subRegister = document.getElementById("subtab-personal-register");
  var personalLoginForm = document.getElementById("personal-login-form");
  var registerForm = document.getElementById("register-form");
  var adminLoginForm = document.getElementById("admin-login-form");
  var adminSetupForm = document.getElementById("admin-setup-form");
  var subAdminSignin = document.getElementById("subtab-admin-signin");
  var subAdminSetup = document.getElementById("subtab-admin-setup");
  var orgLoginForm = document.getElementById("org-login-form");

  function switchAdminAction(action) {
    if (!subAdminSignin || !subAdminSetup) return;
    var isSignin = action === "signin";
    subAdminSignin.classList.toggle("active", isSignin);
    subAdminSetup.classList.toggle("active", !isSignin);
    adminLoginForm.style.display = isSignin ? "block" : "none";
    adminSetupForm.style.display = isSignin ? "none" : "block";
  }

  function setPortalMode(mode) {
    if (!viewSelect) return;
    viewSelect.style.display = "none";
    viewAdmin.style.display = "none";
    viewUser.style.display = "none";

    if (mode === "admin") {
      viewAdmin.style.display = "block";
    } else if (mode === "organisation") {
      viewUser.style.display = "block";
      switchUserType("organisation");
    } else if (mode === "personal" || mode === "personal_register") {
      viewUser.style.display = "block";
      switchUserType("personal");
      switchPersonalAction(mode === "personal_register" ? "register" : "signin");
    } else {
      viewSelect.style.display = "block";
    }
  }

  function switchUserType(kind) {
    if (!tabPersonal || !tabOrg) return;
    var isPersonal = kind === "personal";
    tabPersonal.classList.toggle("active", isPersonal);
    tabPersonal.setAttribute("aria-selected", isPersonal ? "true" : "false");
    tabOrg.classList.toggle("active", !isPersonal);
    tabOrg.setAttribute("aria-selected", !isPersonal ? "true" : "false");
    panelPersonal.style.display = isPersonal ? "block" : "none";
    panelOrg.style.display = isPersonal ? "none" : "block";
  }

  function switchPersonalAction(action) {
    if (!subSignin || !subRegister) return;
    var isSignin = action === "signin";
    subSignin.classList.toggle("active", isSignin);
    subRegister.classList.toggle("active", !isSignin);
    personalLoginForm.style.display = isSignin ? "block" : "none";
    registerForm.style.display = isSignin ? "none" : "block";
  }

  if (portalRoot) {
    setPortalMode(portalRoot.getAttribute("data-initial-mode") || "select");
    var chooseAdmin = document.getElementById("choose-admin-btn");
    var chooseUser = document.getElementById("choose-user-btn");
    if (chooseAdmin) chooseAdmin.addEventListener("click", function () { hideAlert("auth-alert-box"); setPortalMode("admin"); });
    if (chooseUser) chooseUser.addEventListener("click", function () { hideAlert("auth-alert-box"); setPortalMode("personal"); });
    document.querySelectorAll(".js-back-to-select").forEach(function (b) {
      b.addEventListener("click", function () { hideAlert("auth-alert-box"); setPortalMode("select"); });
    });
    if (tabPersonal) tabPersonal.addEventListener("click", function () { hideAlert("auth-alert-box"); switchUserType("personal"); });
    if (tabOrg) tabOrg.addEventListener("click", function () { hideAlert("auth-alert-box"); switchUserType("organisation"); });
    if (subSignin) subSignin.addEventListener("click", function () { hideAlert("auth-alert-box"); switchPersonalAction("signin"); });
    if (subRegister) subRegister.addEventListener("click", function () { hideAlert("auth-alert-box"); switchPersonalAction("register"); });
    if (subAdminSignin) subAdminSignin.addEventListener("click", function () { hideAlert("auth-alert-box"); switchAdminAction("signin"); });
    if (subAdminSetup) subAdminSetup.addEventListener("click", function () { hideAlert("auth-alert-box"); switchAdminAction("setup"); });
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

  if (personalLoginForm) {
    personalLoginForm.addEventListener("submit", function (e) {
      e.preventDefault();
      var rem = personalLoginForm.querySelector('input[name="remember_me"]');
      submitJsonAuth(
        "/login",
        {
          portal: "personal",
          email: document.getElementById("personal-email").value,
          password: document.getElementById("personal-password").value,
          remember_me: rem ? rem.checked : false
        },
        personalLoginForm.querySelector('button[type="submit"]'),
        "auth-alert-box"
      );
    });
  }

  if (orgLoginForm) {
    orgLoginForm.addEventListener("submit", function (e) {
      e.preventDefault();
      var rem = orgLoginForm.querySelector('input[name="remember_me"]');
      submitJsonAuth(
        "/login",
        {
          portal: "organisation",
          username: document.getElementById("org-username").value,
          password: document.getElementById("org-password").value,
          remember_me: rem ? rem.checked : false
        },
        orgLoginForm.querySelector('button[type="submit"]'),
        "auth-alert-box"
      );
    });
  }

  if (adminLoginForm) {
    adminLoginForm.addEventListener("submit", function (e) {
      e.preventDefault();
      var rem = adminLoginForm.querySelector('input[name="remember_me"]');
      submitJsonAuth(
        "/login",
        {
          portal: "admin",
          identifier: document.getElementById("admin-identifier").value,
          password: document.getElementById("admin-password").value,
          remember_me: rem ? rem.checked : false
        },
        adminLoginForm.querySelector('button[type="submit"]'),
        "auth-alert-box"
      );
    });
  }

  if (adminSetupForm) {
    adminSetupForm.addEventListener("submit", function (e) {
      e.preventDefault();
      submitJsonAuth(
        "/api/auth/admin-register",
        {
          organisation_name: document.getElementById("adm-org-name").value,
          organisation_code: document.getElementById("adm-org-code").value,
          name: document.getElementById("adm-name").value,
          username: document.getElementById("adm-username").value,
          email: document.getElementById("adm-email").value,
          password: document.getElementById("adm-password").value,
          confirm_password: document.getElementById("adm-confirm").value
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
      var errors = [];
      if (pw.length < 10) errors.push("Password must be at least 10 characters.");
      if (!/[A-Z]/.test(pw) || !/[a-z]/.test(pw) || !/[0-9]/.test(pw) || !/[^A-Za-z0-9]/.test(pw)) {
        errors.push("Password must contain uppercase, lowercase, a digit, and a symbol.");
      }
      if (pw !== confirmPw) errors.push("Passwords do not match.");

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
