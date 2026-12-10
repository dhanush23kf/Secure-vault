(function () {
  "use strict";

  window.TrustVault = window.TrustVault || {};

  window.TrustVault.getCsrfToken = function () {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") : "";
  };

  window.TrustVault.showToast = function (message, type) {
    var container = document.getElementById("toast-container");
    if (!container) return;
    var toast = document.createElement("div");
    toast.className = "toast " + (type === "error" ? "toast-error" : "toast-success");
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(function () {
      if (toast.parentNode) toast.parentNode.removeChild(toast);
    }, 4000);
  };

  window.TrustVault.apiFetch = async function (url, options) {
    var opts = options ? Object.assign({}, options) : {};
    var headers = new Headers(opts.headers || {});
    var method = (opts.method || "GET").toUpperCase();
    if (["POST", "PUT", "PATCH", "DELETE"].indexOf(method) !== -1) {
      headers.set("X-CSRF-Token", window.TrustVault.getCsrfToken());
    }
    headers.set("Accept", "application/json");
    opts.headers = headers;
    opts.credentials = "same-origin";

    var response = await fetch(url, opts);
    var contentType = response.headers.get("content-type") || "";
    var data = contentType.indexOf("application/json") !== -1 ? await response.json() : null;
    if (!response.ok) {
      var msg = (data && data.error) ? data.error : ("Request failed with status " + response.status);
      var err = new Error(msg);
      err.status = response.status;
      err.data = data;
      throw err;
    }
    return data;
  };

  // Mobile sidebar drawer toggle
  var menuBtn = document.getElementById("mobile-menu-toggle");
  var sidebar = document.getElementById("sidebar");
  var sidebarBackdrop = document.getElementById("sidebar-backdrop");
  var sidebarCloseBtn = document.getElementById("sidebar-close-btn");

  function setSidebarOpen(open) {
    if (!sidebar) return;
    sidebar.classList.toggle("open", open);
    if (sidebarBackdrop) sidebarBackdrop.classList.toggle("open", open);
    document.body.classList.toggle("nav-open", open);
    if (menuBtn) menuBtn.setAttribute("aria-expanded", open ? "true" : "false");
  }

  if (menuBtn && sidebar) {
    menuBtn.addEventListener("click", function () {
      setSidebarOpen(!sidebar.classList.contains("open"));
    });
  }
  if (sidebarCloseBtn) {
    sidebarCloseBtn.addEventListener("click", function () {
      setSidebarOpen(false);
    });
  }
  if (sidebarBackdrop) {
    sidebarBackdrop.addEventListener("click", function () {
      setSidebarOpen(false);
    });
  }
  if (sidebar) {
    sidebar.querySelectorAll(".nav-link").forEach(function (link) {
      link.addEventListener("click", function () {
        if (window.innerWidth <= 900) {
          setSidebarOpen(false);
        }
      });
    });
  }
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") {
      setSidebarOpen(false);
    }
  });

  // Profile update form
  var profileForm = document.getElementById("profile-update-form");
  if (profileForm) {
    profileForm.addEventListener("submit", async function (e) {
      e.preventDefault();
      var feedback = document.getElementById("profile-feedback");
      var saveBtn = document.getElementById("profile-save-btn");
      var nameVal = document.getElementById("profile-name").value;
      saveBtn.disabled = true;
      try {
        var res = await window.TrustVault.apiFetch("/api/users/me", {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ name: nameVal })
        });
        feedback.className = "alert alert-success";
        feedback.textContent = res.message || "Profile updated.";
        feedback.style.display = "block";
        window.TrustVault.showToast("Profile updated.", "success");
      } catch (err) {
        feedback.className = "alert alert-error";
        feedback.textContent = err.message;
        feedback.style.display = "block";
      } finally {
        saveBtn.disabled = false;
      }
    });
  }

  function setupFilterPagination(cfg) {
    var rows = Array.prototype.slice.call(document.querySelectorAll(cfg.rowSelector));
    if (!rows.length) return;
    var state = { page: 1, expandedAll: false };

    function render() {
      var q = cfg.searchEl ? cfg.searchEl.value.trim().toLowerCase() : "";
      var outcome = cfg.outcomeEl ? cfg.outcomeEl.value : "";
      var matched = rows.filter(function (row) {
        var text = (row.getAttribute(cfg.textAttr || "data-action") || row.textContent || "").toLowerCase();
        var rowOutcome = row.getAttribute("data-outcome") || "";
        return (!q || text.indexOf(q) !== -1) && (!outcome || rowOutcome === outcome);
      });

      var sizeVal = cfg.sizeSelect ? cfg.sizeSelect.value : String(cfg.defaultPageSize);
      var pageSize = (state.expandedAll || sizeVal === "all")
        ? Math.max(matched.length, 1)
        : Math.max(parseInt(sizeVal, 10) || cfg.defaultPageSize, 1);

      var totalPages = Math.max(Math.ceil(matched.length / pageSize), 1);
      if (state.page > totalPages) state.page = totalPages;
      if (state.page < 1) state.page = 1;

      var startIdx = (state.page - 1) * pageSize;
      var endIdx = startIdx + pageSize;

      rows.forEach(function (row) { row.style.display = "none"; });
      matched.slice(startIdx, endIdx).forEach(function (row) { row.style.display = ""; });

      if (cfg.emptyEl) {
        cfg.emptyEl.style.display = matched.length === 0 ? "flex" : "none";
      }
      if (cfg.summaryEl) {
        if (matched.length === 0) {
          cfg.summaryEl.textContent = "0 matching events";
        } else {
          var shownEnd = Math.min(endIdx, matched.length);
          cfg.summaryEl.textContent = "Showing " + (startIdx + 1) + "-" + shownEnd + " of " + matched.length;
        }
      }
      if (cfg.pageInfoEl) {
        cfg.pageInfoEl.textContent = state.page + " / " + totalPages;
      }
      if (cfg.prevBtn) cfg.prevBtn.disabled = state.page <= 1 || matched.length === 0;
      if (cfg.nextBtn) cfg.nextBtn.disabled = state.page >= totalPages || matched.length === 0;
    }

    function resetAndRender() {
      state.page = 1;
      render();
    }

    if (cfg.searchEl) cfg.searchEl.addEventListener("input", resetAndRender);
    if (cfg.outcomeEl) cfg.outcomeEl.addEventListener("change", resetAndRender);
    if (cfg.sizeSelect) cfg.sizeSelect.addEventListener("change", resetAndRender);
    if (cfg.prevBtn) {
      cfg.prevBtn.addEventListener("click", function () {
        if (state.page > 1) { state.page -= 1; render(); }
      });
    }
    if (cfg.nextBtn) {
      cfg.nextBtn.addEventListener("click", function () {
        state.page += 1;
        render();
      });
    }
    if (cfg.toggleBtn) {
      var idleToggleText = cfg.toggleBtn.textContent || "More";
      cfg.toggleBtn.addEventListener("click", function () {
        state.expandedAll = !state.expandedAll;
        state.page = 1;
        cfg.toggleBtn.setAttribute("data-expanded", state.expandedAll ? "1" : "0");
        cfg.toggleBtn.textContent = state.expandedAll ? "Show less" : idleToggleText;
        render();
      });
    }

    render();
  }

  // Dashboard Recent Activity Filter + Pagination + More toggle (4 visible initially)
  setupFilterPagination({
    rowSelector: "[data-dash-activity-row]",
    textAttr: "data-action",
    searchEl: document.getElementById("dash-activity-search"),
    outcomeEl: document.getElementById("dash-activity-outcome"),
    emptyEl: document.getElementById("dash-activity-empty-filter"),
    summaryEl: document.getElementById("dash-activity-summary"),
    pageInfoEl: document.getElementById("dash-activity-page-info"),
    prevBtn: document.getElementById("dash-activity-prev"),
    nextBtn: document.getElementById("dash-activity-next"),
    toggleBtn: document.getElementById("toggle-activity-btn"),
    defaultPageSize: 4
  });

  // Audit table search/filter + pagination
  setupFilterPagination({
    rowSelector: "tr[data-audit-row]",
    searchEl: document.getElementById("audit-search-input"),
    outcomeEl: document.getElementById("audit-outcome-filter"),
    sizeSelect: document.getElementById("audit-page-size"),
    summaryEl: document.getElementById("audit-page-summary"),
    pageInfoEl: document.getElementById("audit-page-info"),
    prevBtn: document.getElementById("audit-prev-btn"),
    nextBtn: document.getElementById("audit-next-btn"),
    defaultPageSize: 10
  });

  // Admin verify chain button
  var verifyBtn = document.getElementById("verify-audit-btn");
  if (verifyBtn) {
    verifyBtn.addEventListener("click", async function () {
      var resultBox = document.getElementById("admin-verify-result");
      verifyBtn.disabled = true;
      try {
        var report = await window.TrustVault.apiFetch("/api/admin/audit/verify");
        resultBox.textContent = "VERIFIED (" + report.total_events + " events, head #" + report.head_sequence + ", hash " + report.head_hash + ")";
        window.TrustVault.showToast("Audit chain verified intact.", "success");
      } catch (err) {
        resultBox.textContent = "TAMPERING DETECTED: " + err.message;
        window.TrustVault.showToast(err.message, "error");
      } finally {
        verifyBtn.disabled = false;
      }
    });
  }

  // Admin user status toggle
  document.querySelectorAll(".js-toggle-user-status").forEach(function (btn) {
    btn.addEventListener("click", async function () {
      var userId = btn.getAttribute("data-user-id");
      var nextStatus = btn.getAttribute("data-next-status");
      btn.disabled = true;
      try {
        var res = await window.TrustVault.apiFetch("/api/admin/users/" + encodeURIComponent(userId) + "/status", {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ status: nextStatus })
        });
        window.TrustVault.showToast(res.message || "User updated.", "success");
        window.location.reload();
      } catch (err) {
        window.TrustVault.showToast(err.message, "error");
        btn.disabled = false;
      }
    });
  });
})();
