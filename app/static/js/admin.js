(function () {
  "use strict";

  var adminRoot = document.getElementById("admin-console-root");
  if (!adminRoot) return;

  document.querySelectorAll("[data-bar-pct]").forEach(function (el) {
    var pct = parseFloat(el.getAttribute("data-bar-pct") || "0");
    if (!isNaN(pct)) {
      el.style.width = Math.max(0, Math.min(100, pct)) + "%";
    }
  });

  var nav = document.getElementById("primary-sidebar-nav");
  var navBtns = nav ? nav.querySelectorAll("[data-admin-section]") : [];
  var sections = document.querySelectorAll(".admin-section");
  var topTitle = document.getElementById("main-topbar-title");

  function showSection(name) {
    navBtns.forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-admin-section") === name);
    });
    sections.forEach(function (sec) {
      sec.classList.toggle("active", sec.id === "section-" + name);
    });
    if (topTitle) {
      if (name === "overview") {
        topTitle.textContent = adminRoot.getAttribute("data-welcome-greeting") || "Welcome back!";
      } else {
        var activeBtn = nav ? nav.querySelector('[data-admin-section="' + name + '"]') : null;
        if (activeBtn) topTitle.textContent = "Administration — " + activeBtn.textContent.trim();
      }
    }
  }

  navBtns.forEach(function (btn) {
    btn.addEventListener("click", function (e) {
      e.preventDefault();
      var target = btn.getAttribute("data-admin-section");
      showSection(target);
      window.history.replaceState(null, "", "#" + target);
    });
  });

  document.addEventListener("click", function (e) {
    var jumpEl = e.target.closest("[data-admin-jump]");
    if (!jumpEl) return;
    e.preventDefault();
    var target = jumpEl.getAttribute("data-admin-jump");
    if (target) {
      showSection(target);
      window.history.replaceState(null, "", "#" + target);
    }
  });

  var overviewMemberSearch = document.getElementById("overview-member-search");
  if (overviewMemberSearch) {
    overviewMemberSearch.addEventListener("input", function () {
      var q = overviewMemberSearch.value.trim().toLowerCase();
      document.querySelectorAll("tr[data-overview-member-row]").forEach(function (row) {
        var text = (row.textContent || "").toLowerCase();
        row.style.display = (!q || text.indexOf(q) !== -1) ? "" : "none";
      });
    });
  }

  if (window.location.hash) {
    var h = window.location.hash.replace("#", "");
    if (document.getElementById("section-" + h)) showSection(h);
  } else {
    showSection("overview");
  }

  // Generate strong temporary password client-side helper
  var genBtn = document.getElementById("generate-temp-pw-btn");
  var tempPwInput = document.getElementById("cu-temp-pw");
  if (genBtn && tempPwInput) {
    genBtn.addEventListener("click", function () {
      var upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
      var lower = "abcdefghijkmnpqrstuvwxyz";
      var digits = "23456789";
      var syms = "!@#$%&*-_";
      var all = upper + lower + digits + syms;
      var arr = new Uint32Array(14);
      window.crypto.getRandomValues(arr);
      var chars = [
        upper[arr[0] % upper.length],
        lower[arr[1] % lower.length],
        digits[arr[2] % digits.length],
        syms[arr[3] % syms.length]
      ];
      for (var i = 4; i < 14; i++) {
        chars.push(all[arr[i] % all.length]);
      }
      tempPwInput.value = chars.join("");
    });
  }

  // Auto-mail permission modal & Create Organisational User
  var autoMailModal = document.getElementById("automail-confirm-modal");
  var autoMailText = document.getElementById("automail-confirm-text");
  var autoMailYesBtn = document.getElementById("automail-yes-btn");
  var autoMailNoBtn = document.getElementById("automail-no-btn");
  var autoMailCancelBtn = document.getElementById("automail-cancel-btn");
  var createMemberForm = document.getElementById("create-member-form");
  var pendingMemberPayload = null;

  async function submitMemberCreation(sendEmail) {
    if (!pendingMemberPayload) return;
    var btn = document.getElementById("create-member-btn");
    var fb = document.getElementById("create-member-feedback");
    if (autoMailYesBtn) autoMailYesBtn.disabled = true;
    if (autoMailNoBtn) autoMailNoBtn.disabled = true;
    if (btn) btn.disabled = true;

    try {
      var payload = Object.assign({}, pendingMemberPayload, { send_email: Boolean(sendEmail) });
      var res = await window.TrustVault.apiFetch("/api/admin/members", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      if (autoMailModal) autoMailModal.classList.remove("open");
      var successMsg = res.message || (
        sendEmail
          ? ("Account created! Credentials have been automatically mailed to " + payload.email + ".")
          : ("Account created for " + payload.email + " without sending auto-mail.")
      );
      if (fb) {
        fb.className = "alert alert-success";
        fb.textContent = successMsg;
        fb.style.display = "block";
      }
      window.TrustVault.showToast(successMsg, "success");
      pendingMemberPayload = null;
      if (createMemberForm) createMemberForm.reset();
      setTimeout(function () {
        window.location.hash = "members";
        window.location.reload();
      }, 900);
    } catch (err) {
      if (autoMailModal) autoMailModal.classList.remove("open");
      if (fb) {
        fb.className = "alert alert-error";
        fb.textContent = err.message;
        fb.style.display = "block";
      }
      window.TrustVault.showToast(err.message, "error");
    } finally {
      if (autoMailYesBtn) autoMailYesBtn.disabled = false;
      if (autoMailNoBtn) autoMailNoBtn.disabled = false;
      if (btn) btn.disabled = false;
    }
  }

  if (autoMailCancelBtn) {
    autoMailCancelBtn.addEventListener("click", function () {
      pendingMemberPayload = null;
      if (autoMailModal) autoMailModal.classList.remove("open");
    });
  }
  if (autoMailYesBtn) {
    autoMailYesBtn.addEventListener("click", function () {
      submitMemberCreation(true);
    });
  }
  if (autoMailNoBtn) {
    autoMailNoBtn.addEventListener("click", function () {
      submitMemberCreation(false);
    });
  }

  if (createMemberForm) {
    createMemberForm.addEventListener("submit", async function (e) {
      e.preventDefault();
      var btn = document.getElementById("create-member-btn");
      var fb = document.getElementById("create-member-feedback");
      if (fb) fb.style.display = "none";
      if (btn) btn.disabled = true;

      var orgSel = document.getElementById("cu-org");
      var emailVal = document.getElementById("cu-email").value.trim();
      var payload = {
        name: document.getElementById("cu-name").value,
        username: document.getElementById("cu-username").value,
        email: emailVal,
        organisation_id: orgSel ? (orgSel.value || null) : null,
        team_id: document.getElementById("cu-team").value || null,
        role: document.getElementById("cu-role").value,
        temporary_password: document.getElementById("cu-temp-pw").value || null
      };

      try {
        await window.TrustVault.apiFetch("/api/admin/members/validate", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload)
        });
        pendingMemberPayload = payload;
        if (autoMailText) {
          autoMailText.textContent = "Do you want to automatically send the login credentials to " + emailVal + "?";
        }
        if (autoMailModal) {
          autoMailModal.classList.add("open");
        } else {
          await submitMemberCreation(true);
        }
      } catch (err) {
        pendingMemberPayload = null;
        if (fb) {
          fb.className = "alert alert-error";
          fb.textContent = err.message;
          fb.style.display = "block";
        }
        window.TrustVault.showToast(err.message, "error");
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  }

  // Member search and filter
  var mSearch = document.getElementById("member-search-input");
  var mTeam = document.getElementById("member-team-filter");
  var mStatus = document.getElementById("member-status-filter");
  function filterMembers() {
    var q = mSearch ? mSearch.value.trim().toLowerCase() : "";
    var t = mTeam ? mTeam.value : "";
    var s = mStatus ? mStatus.value : "";
    document.querySelectorAll("tr[data-member-row]").forEach(function (row) {
      var matchQ = !q || row.textContent.toLowerCase().indexOf(q) !== -1;
      var matchT = !t || (row.getAttribute("data-team") || "") === t;
      var matchS = !s || (row.getAttribute("data-status") || "") === s;
      row.style.display = (matchQ && matchT && matchS) ? "" : "none";
    });
  }
  if (mSearch) mSearch.addEventListener("input", filterMembers);
  if (mTeam) mTeam.addEventListener("change", filterMembers);
  if (mStatus) mStatus.addEventListener("change", filterMembers);

  // Edit member modal
  var editModal = document.getElementById("edit-member-modal");
  var closeEditBtn = document.getElementById("close-edit-member-modal");
  var editForm = document.getElementById("edit-member-form");
  if (closeEditBtn) closeEditBtn.addEventListener("click", function () { editModal.classList.remove("open"); });

  document.querySelectorAll(".js-admin-edit-member").forEach(function (btn) {
    btn.addEventListener("click", function () {
      document.getElementById("edit-member-id").value = btn.getAttribute("data-user-id");
      document.getElementById("edit-member-name").value = btn.getAttribute("data-name") || "";
      document.getElementById("edit-member-team").value = btn.getAttribute("data-team-id") || "";
      editModal.classList.add("open");
    });
  });

  if (editForm) {
    editForm.addEventListener("submit", async function (e) {
      e.preventDefault();
      var uid = document.getElementById("edit-member-id").value;
      try {
        await window.TrustVault.apiFetch("/api/admin/members/" + encodeURIComponent(uid), {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name: document.getElementById("edit-member-name").value,
            team_id: document.getElementById("edit-member-team").value || ""
          })
        });
        window.TrustVault.showToast("Member updated.", "success");
        window.location.hash = "members";
        window.location.reload();
      } catch (err) {
        window.TrustVault.showToast(err.message, "error");
      }
    });
  }

  // Member status toggle (Deactivate / Reactivate)
  document.querySelectorAll(".js-admin-status").forEach(function (btn) {
    btn.addEventListener("click", async function () {
      var uid = btn.getAttribute("data-user-id");
      var nextStatus = btn.getAttribute("data-next-status");
      btn.disabled = true;
      try {
        var res = await window.TrustVault.apiFetch("/api/admin/members/" + encodeURIComponent(uid) + "/status", {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ status: nextStatus })
        });
        window.TrustVault.showToast(res.message, "success");
        window.location.hash = "members";
        window.location.reload();
      } catch (err) {
        window.TrustVault.showToast(err.message, "error");
        btn.disabled = false;
      }
    });
  });

  // Reset password
  document.querySelectorAll(".js-admin-reset-pw").forEach(function (btn) {
    btn.addEventListener("click", async function () {
      var uid = btn.getAttribute("data-user-id");
      var uname = btn.getAttribute("data-username") || uid;
      if (!window.confirm("Issue a new temporary password for \"" + uname + "\" and revoke active sessions?")) return;
      try {
        var res = await window.TrustVault.apiFetch("/api/admin/members/" + encodeURIComponent(uid) + "/reset-password", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({})
        });
        openCredentialsModal(uname, res.temporary_password);
      } catch (err) {
        window.TrustVault.showToast(err.message, "error");
      }
    });
  });

  // Revoke access
  document.querySelectorAll(".js-admin-revoke").forEach(function (btn) {
    btn.addEventListener("click", async function () {
      var uid = btn.getAttribute("data-user-id");
      try {
        var res = await window.TrustVault.apiFetch("/api/admin/members/" + encodeURIComponent(uid) + "/revoke-access", {
          method: "POST"
        });
        window.TrustVault.showToast(res.message, "success");
      } catch (err) {
        window.TrustVault.showToast(err.message, "error");
      }
    });
  });

  // Delete member
  document.querySelectorAll(".js-admin-delete-member").forEach(function (btn) {
    btn.addEventListener("click", async function () {
      var uid = btn.getAttribute("data-user-id");
      var name = btn.getAttribute("data-name") || "this member";
      if (!window.confirm("Permanently delete member \"" + name + "\"? Their active sessions and shares will be revoked.")) return;
      try {
        await window.TrustVault.apiFetch("/api/admin/members/" + encodeURIComponent(uid), { method: "DELETE" });
        window.TrustVault.showToast("Member deleted.", "success");
        window.location.hash = "members";
        window.location.reload();
      } catch (err) {
        window.TrustVault.showToast(err.message, "error");
      }
    });
  });

  // Teams create & delete
  var createTeamForm = document.getElementById("create-team-form");
  if (createTeamForm) {
    createTeamForm.addEventListener("submit", async function (e) {
      e.preventDefault();
      try {
        await window.TrustVault.apiFetch("/api/admin/teams", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            team_name: document.getElementById("team-name-input").value,
            description: document.getElementById("team-desc-input").value
          })
        });
        window.TrustVault.showToast("Team created.", "success");
        window.location.hash = "teams";
        window.location.reload();
      } catch (err) {
        window.TrustVault.showToast(err.message, "error");
      }
    });
  }

  document.querySelectorAll(".js-delete-team").forEach(function (btn) {
    btn.addEventListener("click", async function () {
      var tid = btn.getAttribute("data-team-id");
      var tname = btn.getAttribute("data-team-name");
      if (!window.confirm("Delete team \"" + tname + "\"?")) return;
      try {
        await window.TrustVault.apiFetch("/api/admin/teams/" + encodeURIComponent(tid), { method: "DELETE" });
        window.TrustVault.showToast("Team deleted.", "success");
        window.location.hash = "teams";
        window.location.reload();
      } catch (err) {
        window.TrustVault.showToast(err.message, "error");
      }
    });
  });

  // Organisation update & Super-Admin create org
  var orgUpdateForm = document.getElementById("org-update-form");
  if (orgUpdateForm) {
    orgUpdateForm.addEventListener("submit", async function (e) {
      e.preventDefault();
      var oid = orgUpdateForm.getAttribute("data-org-id");
      try {
        await window.TrustVault.apiFetch("/api/admin/organisation/" + encodeURIComponent(oid), {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ organisation_name: document.getElementById("org-name-input").value })
        });
        window.TrustVault.showToast("Organisation updated.", "success");
      } catch (err) {
        window.TrustVault.showToast(err.message, "error");
      }
    });
  }

  var createOrgForm = document.getElementById("create-org-form");
  if (createOrgForm) {
    createOrgForm.addEventListener("submit", async function (e) {
      e.preventDefault();
      try {
        await window.TrustVault.apiFetch("/api/admin/organisations", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            organisation_name: document.getElementById("new-org-name").value,
            organisation_code: document.getElementById("new-org-code").value
          })
        });
        window.TrustVault.showToast("Organisation created.", "success");
        window.location.hash = "organisation";
        window.location.reload();
      } catch (err) {
        window.TrustVault.showToast(err.message, "error");
      }
    });
  }
})();
