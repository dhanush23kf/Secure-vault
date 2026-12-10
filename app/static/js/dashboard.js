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

  // Spotlight hover radial tracking
  document.querySelectorAll(".spotlight-card").forEach(function (card) {
    card.addEventListener("mousemove", function (e) {
      var rect = card.getBoundingClientRect();
      card.style.setProperty("--mx", (e.clientX - rect.left) + "px");
      card.style.setProperty("--my", (e.clientY - rect.top) + "px");
    });
  });

  // Quick Command Palette (Ctrl+K / Cmd+K)
  var cmdBackdrop = document.getElementById("cmd-palette-backdrop");
  var cmdTrigger = document.getElementById("cmd-palette-trigger");
  var cmdInput = document.getElementById("cmd-palette-input");
  var cmdList = document.getElementById("cmd-palette-list");
  var cmdSelectedIdx = 0;

  function buildCommandItems() {
    var items = [];
    document.querySelectorAll("#primary-sidebar-nav a.nav-link").forEach(function (link) {
      var label = (link.textContent || "").trim();
      var href = link.getAttribute("href");
      if (label && href) {
        items.push({
          title: label,
          sub: "Navigate",
          action: function () {
            window.location.href = href;
          }
        });
      }
    });
    document.querySelectorAll(".vault-doc-card[data-doc-name]").forEach(function (card) {
      var name = card.getAttribute("data-doc-name");
      var docId = card.getAttribute("data-doc-id");
      if (name && docId) {
        items.push({
          title: name,
          sub: "Inspect document",
          action: function () {
            window.location.href = "/documents/" + encodeURIComponent(docId) + "/viewer";
          }
        });
      }
    });
    var themeBtn = document.querySelector(".js-theme-toggle");
    if (themeBtn) {
      items.push({
        title: "Toggle Dark / Light Theme",
        sub: "Appearance",
        action: function () {
          themeBtn.click();
        }
      });
    }
    var verifyBtnEl = document.getElementById("verify-audit-btn");
    if (verifyBtnEl) {
      items.push({
        title: "Run Cryptographic Audit Verification",
        sub: "HMAC-SHA256",
        action: function () {
          verifyBtnEl.click();
        }
      });
    }
    var logoutForm = document.getElementById("sidebar-logout-form");
    if (logoutForm) {
      items.push({
        title: "Sign Out & Revoke Session",
        sub: "Security",
        action: function () {
          logoutForm.submit();
        }
      });
    }
    return items;
  }

  function renderCommandList(filterText) {
    if (!cmdList) return;
    var q = (filterText || "").trim().toLowerCase();
    var all = buildCommandItems().filter(function (item) {
      return !q || item.title.toLowerCase().indexOf(q) !== -1 || item.sub.toLowerCase().indexOf(q) !== -1;
    });
    cmdSelectedIdx = 0;
    cmdList.textContent = "";
    if (all.length === 0) {
      var empty = document.createElement("div");
      empty.style.padding = "1rem";
      empty.style.textAlign = "center";
      empty.style.fontSize = "0.85rem";
      empty.style.color = "var(--text-muted)";
      empty.textContent = "No matching commands or documents.";
      cmdList.appendChild(empty);
      return;
    }
    all.slice(0, 12).forEach(function (item, idx) {
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "cmd-item" + (idx === 0 ? " selected" : "");
      var left = document.createElement("span");
      left.textContent = item.title;
      var right = document.createElement("span");
      right.className = "cmd-item-sub";
      right.textContent = item.sub;
      btn.appendChild(left);
      btn.appendChild(right);
      btn.addEventListener("click", function () {
        closeCmdPalette();
        item.action();
      });
      btn._cmdAction = item.action;
      cmdList.appendChild(btn);
    });
  }

  function openCmdPalette() {
    if (!cmdBackdrop) return;
    cmdBackdrop.classList.add("open");
    if (cmdInput) {
      cmdInput.value = "";
      renderCommandList("");
      setTimeout(function () { cmdInput.focus(); }, 20);
    }
  }

  function closeCmdPalette() {
    if (!cmdBackdrop) return;
    cmdBackdrop.classList.remove("open");
  }

  if (cmdTrigger) cmdTrigger.addEventListener("click", openCmdPalette);
  if (cmdBackdrop) {
    cmdBackdrop.addEventListener("click", function (e) {
      if (e.target === cmdBackdrop) closeCmdPalette();
    });
  }
  if (cmdInput) {
    cmdInput.addEventListener("input", function () {
      renderCommandList(cmdInput.value);
    });
    cmdInput.addEventListener("keydown", function (e) {
      var rows = cmdList ? cmdList.querySelectorAll(".cmd-item") : [];
      if (!rows.length) return;
      if (e.key === "ArrowDown") {
        e.preventDefault();
        rows[cmdSelectedIdx].classList.remove("selected");
        cmdSelectedIdx = (cmdSelectedIdx + 1) % rows.length;
        rows[cmdSelectedIdx].classList.add("selected");
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        rows[cmdSelectedIdx].classList.remove("selected");
        cmdSelectedIdx = (cmdSelectedIdx - 1 + rows.length) % rows.length;
        rows[cmdSelectedIdx].classList.add("selected");
      } else if (e.key === "Enter") {
        e.preventDefault();
        var chosen = rows[cmdSelectedIdx];
        if (chosen && chosen._cmdAction) {
          closeCmdPalette();
          chosen._cmdAction();
        }
      }
    });
  }
  document.addEventListener("keydown", function (e) {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (cmdBackdrop && cmdBackdrop.classList.contains("open")) {
        closeCmdPalette();
      } else {
        openCmdPalette();
      }
    } else if (e.key === "Escape") {
      closeCmdPalette();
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

  // Audit table search/filter
  var auditSearch = document.getElementById("audit-search-input");
  var auditOutcome = document.getElementById("audit-outcome-filter");
  function filterAuditRows() {
    var q = auditSearch ? auditSearch.value.trim().toLowerCase() : "";
    var outcome = auditOutcome ? auditOutcome.value : "";
    document.querySelectorAll("tr[data-audit-row]").forEach(function (row) {
      var text = row.textContent.toLowerCase();
      var rowOutcome = row.getAttribute("data-outcome") || "";
      var matchQ = !q || text.indexOf(q) !== -1;
      var matchOutcome = !outcome || rowOutcome === outcome;
      row.style.display = (matchQ && matchOutcome) ? "" : "none";
    });
  }
  if (auditSearch) auditSearch.addEventListener("input", filterAuditRows);
  if (auditOutcome) auditOutcome.addEventListener("change", filterAuditRows);

  // Admin verify chain button + visual block sweep animation
  var verifyBtn = document.getElementById("verify-audit-btn");
  if (verifyBtn) {
    verifyBtn.addEventListener("click", async function () {
      var resultBox = document.getElementById("admin-verify-result");
      var blocks = Array.prototype.slice.call(document.querySelectorAll(".chain-block"));
      verifyBtn.disabled = true;
      blocks.forEach(function (b) {
        b.classList.remove("is-verified", "is-verifying");
      });
      try {
        var report = await window.TrustVault.apiFetch("/api/admin/audit/verify");
        blocks.forEach(function (b, idx) {
          setTimeout(function () {
            b.classList.add("is-verifying");
            setTimeout(function () {
              b.classList.remove("is-verifying");
              b.classList.add("is-verified");
            }, 180);
          }, idx * 80);
        });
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
