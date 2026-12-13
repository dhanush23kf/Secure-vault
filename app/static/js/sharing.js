(function () {
  "use strict";

  var modal = document.getElementById("share-modal");
  if (!modal) return;

  var closeBtn = document.getElementById("close-share-modal");
  var docIdInput = document.getElementById("share-doc-id");
  var docNameLabel = document.getElementById("share-modal-doc-name");
  var searchInput = document.getElementById("recipient-search-input");
  var searchDropdown = document.getElementById("recipient-search-results");
  var recipientIdInput = document.getElementById("selected-recipient-id");
  var permissionSelect = document.getElementById("share-permission-select");
  var grantForm = document.getElementById("grant-share-form");
  var shareFeedback = document.getElementById("share-feedback");
  var sharesTbody = document.getElementById("shares-list-tbody");
  var teamSection = document.getElementById("team-members-section");
  var teamHeading = document.getElementById("team-members-heading");
  var teamTbody = document.getElementById("team-members-tbody");
  var teamFilterInput = document.getElementById("team-member-filter");
  var shareAllTeamBtn = document.getElementById("share-all-team-btn");
  var revokeAllSharesBtn = document.getElementById("revoke-all-shares-btn");
  var clearFormBtn = document.getElementById("clear-share-form-btn");
  var activeCountBadge = document.getElementById("share-active-count-badge");
  var countShareAll = document.getElementById("count-share-all");
  var countShareActive = document.getElementById("count-share-active");
  var countShareRevoked = document.getElementById("count-share-revoked");
  var filterButtons = document.querySelectorAll("[data-share-filter]");
  var permChoiceButtons = document.querySelectorAll("[data-perm-choice]");
  var manageModal = document.getElementById("manage-access-modal");
  var closeManageBtn = document.getElementById("close-manage-modal");
  var manageDocNameLabel = document.getElementById("manage-modal-doc-name");
  var manageFeedback = document.getElementById("manage-feedback");
  var openManageFromShareBtn = document.getElementById("open-manage-from-share-btn");
  var backToShareBtn = document.getElementById("back-to-share-btn");
  var shareHeaderActiveCount = document.getElementById("share-header-active-count");

  var searchTimer = null;
  var currentShareFilter = "all";
  var latestShares = [];
  var latestUnsharedColleagues = [];

  function showShareFeedback(msg, isError) {
    var target = (manageModal && manageModal.classList.contains("open") && manageFeedback)
      ? manageFeedback
      : shareFeedback;
    if (!target) return;
    target.className = isError ? "alert alert-error" : "alert alert-success";
    target.textContent = msg;
    target.style.display = "block";
  }

  function syncPermPills(value) {
    permChoiceButtons.forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-perm-choice") === value);
    });
  }

  permChoiceButtons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      var val = btn.getAttribute("data-perm-choice") || "view";
      if (permissionSelect) permissionSelect.value = val;
      syncPermPills(val);
    });
  });

  if (permissionSelect) {
    permissionSelect.addEventListener("change", function () {
      syncPermPills(permissionSelect.value);
    });
  }

  if (clearFormBtn) {
    clearFormBtn.addEventListener("click", function () {
      if (searchInput) searchInput.value = "";
      if (recipientIdInput) recipientIdInput.value = "";
      if (searchDropdown) searchDropdown.style.display = "none";
      if (permissionSelect) permissionSelect.value = "view";
      syncPermPills("view");
    });
  }

  function applyTeamFilter() {
    if (!teamTbody || !teamFilterInput) return;
    var q = teamFilterInput.value.trim().toLowerCase();
    teamTbody.querySelectorAll("tr[data-team-member-search]").forEach(function (row) {
      var text = row.getAttribute("data-team-member-search") || "";
      row.style.display = (!q || text.indexOf(q) !== -1) ? "" : "none";
    });
  }

  if (teamFilterInput) {
    teamFilterInput.addEventListener("input", applyTeamFilter);
  }

  function renderTeamMembers(docId, colleagueData, activeShareByRecipient) {
    if (!teamSection || !teamTbody) return;
    teamTbody.textContent = "";
    latestUnsharedColleagues = [];

    var teamMembers = colleagueData.team_members || [];
    var orgMembers = colleagueData.org_members || [];
    var allColleagues = teamMembers.concat(orgMembers);

    if (allColleagues.length === 0) {
      teamSection.style.display = "none";
      if (shareAllTeamBtn) shareAllTeamBtn.style.display = "none";
      return;
    }

    if (teamHeading) {
      teamHeading.textContent = colleagueData.team_name
        ? ("Members in " + colleagueData.team_name + " & Organisation")
        : "Organisation Members";
    }
    teamSection.style.display = "block";

    allColleagues.forEach(function (member) {
      var currentPerm = activeShareByRecipient[member.id] || "";
      var alreadyShared = Boolean(currentPerm);
      if (!alreadyShared) {
        latestUnsharedColleagues.push(member);
      }

      var tr = document.createElement("tr");
      tr.setAttribute(
        "data-team-member-search",
        [member.name, member.username, member.email, member.team_name].filter(Boolean).join(" ").toLowerCase()
      );

      var tdInfo = document.createElement("td");
      var nameEl = document.createElement("strong");
      nameEl.textContent = member.name;
      tdInfo.appendChild(nameEl);

      if (member.team_name) {
        var teamBadge = document.createElement("span");
        teamBadge.className = "badge badge-info";
        teamBadge.style.marginLeft = "0.4rem";
        teamBadge.textContent = member.team_name;
        tdInfo.appendChild(teamBadge);
      }

      var subEl = document.createElement("div");
      subEl.style.fontSize = "0.78rem";
      subEl.style.color = "var(--text-muted)";
      subEl.textContent = member.username ? (member.username + " (" + member.email + ")") : member.email;
      tdInfo.appendChild(subEl);
      tr.appendChild(tdInfo);

      var tdPerm = document.createElement("td");
      var permSel = document.createElement("select");
      permSel.className = "form-control";
      permSel.style.padding = "0.25rem 0.45rem";
      permSel.style.fontSize = "0.82rem";
      [
        { value: "view", label: "View only" },
        { value: "download", label: "Download" }
      ].forEach(function (optInfo) {
        var opt = document.createElement("option");
        opt.value = optInfo.value;
        opt.textContent = optInfo.label;
        if (alreadyShared && currentPerm === optInfo.value) {
          opt.selected = true;
        }
        permSel.appendChild(opt);
      });
      tdPerm.appendChild(permSel);
      tr.appendChild(tdPerm);

      var tdAct = document.createElement("td");
      var actionBtn = document.createElement("button");
      actionBtn.type = "button";
      actionBtn.className = alreadyShared ? "btn btn-secondary btn-sm" : "btn btn-primary btn-sm";
      actionBtn.textContent = alreadyShared ? "Save" : "Share";
      actionBtn.addEventListener("click", async function () {
        actionBtn.disabled = true;
        try {
          if (alreadyShared) {
            await window.TrustVault.apiFetch(
              "/api/documents/" + encodeURIComponent(docId) + "/shares/" + encodeURIComponent(member.id),
              {
                method: "PATCH",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ permission: permSel.value })
              }
            );
            showShareFeedback("Saved " + member.name + " permission (" + permSel.value + ").", false);
            window.TrustVault.showToast("Permission saved for " + member.name + ".", "success");
          } else {
            await window.TrustVault.apiFetch("/api/documents/" + encodeURIComponent(docId) + "/shares", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                recipient_id: member.id,
                permission: permSel.value
              })
            });
            showShareFeedback("Shared with " + member.name + " (" + permSel.value + ").", false);
            window.TrustVault.showToast("Document shared with " + member.name + ".", "success");
          }
          await refreshShares(docId);
        } catch (err) {
          showShareFeedback(err.message, true);
          actionBtn.disabled = false;
        }
      });
      tdAct.appendChild(actionBtn);
      tr.appendChild(tdAct);

      teamTbody.appendChild(tr);
    });

    if (shareAllTeamBtn) {
      shareAllTeamBtn.style.display = latestUnsharedColleagues.length > 0 ? "inline-flex" : "none";
      shareAllTeamBtn.disabled = false;
    }
    applyTeamFilter();
  }

  function renderSharesTable(docId, shares) {
    if (!sharesTbody) return;
    sharesTbody.textContent = "";

    var activeShares = shares.filter(function (s) { return s.active; });
    var revokedShares = shares.filter(function (s) { return !s.active; });

    if (activeCountBadge) activeCountBadge.textContent = activeShares.length + " Active";
    if (shareHeaderActiveCount) shareHeaderActiveCount.textContent = String(activeShares.length);
    if (countShareAll) countShareAll.textContent = String(shares.length);
    if (countShareActive) countShareActive.textContent = String(activeShares.length);
    if (countShareRevoked) countShareRevoked.textContent = String(revokedShares.length);
    if (revokeAllSharesBtn) {
      revokeAllSharesBtn.style.display = activeShares.length > 0 ? "inline-flex" : "none";
      revokeAllSharesBtn.disabled = false;
    }

    var filtered = shares;
    if (currentShareFilter === "active") filtered = activeShares;
    if (currentShareFilter === "revoked") filtered = revokedShares;

    if (filtered.length === 0) {
      var emptyRow = document.createElement("tr");
      var td = document.createElement("td");
      td.colSpan = 4;
      td.textContent = shares.length === 0
        ? "No sharing history for this document."
        : ("No " + currentShareFilter + " shares found.");
      td.style.color = "var(--text-muted)";
      emptyRow.appendChild(td);
      sharesTbody.appendChild(emptyRow);
      return;
    }

    filtered.forEach(function (sh) {
      var tr = document.createElement("tr");

      var tdRec = document.createElement("td");
      if (sh.recipient) {
        var recName = document.createElement("strong");
        recName.textContent = sh.recipient.name;
        tdRec.appendChild(recName);
        var recEmail = document.createElement("div");
        recEmail.style.fontSize = "0.76rem";
        recEmail.style.color = "var(--text-muted)";
        recEmail.textContent = sh.recipient.email;
        tdRec.appendChild(recEmail);
      } else {
        tdRec.textContent = sh.recipient_id;
      }
      tr.appendChild(tdRec);

      var tdPerm = document.createElement("td");
      if (sh.active) {
        var sel = document.createElement("select");
        sel.className = "form-control";
        sel.style.padding = "0.25rem 0.45rem";
        sel.style.fontSize = "0.82rem";
        ["view", "download"].forEach(function (optVal) {
          var opt = document.createElement("option");
          opt.value = optVal;
          opt.textContent = optVal;
          if (sh.permission === optVal) opt.selected = true;
          sel.appendChild(opt);
        });
        sel.addEventListener("change", async function () {
          try {
            await window.TrustVault.apiFetch(
              "/api/documents/" + encodeURIComponent(docId) + "/shares/" + encodeURIComponent(sh.recipient_id),
              {
                method: "PATCH",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ permission: sel.value })
              }
            );
            showShareFeedback("Permission updated to " + sel.value + ".", false);
            window.TrustVault.showToast("Permission updated.", "success");
          } catch (err) {
            showShareFeedback(err.message, true);
            await refreshShares(docId);
          }
        });
        tdPerm.appendChild(sel);
      } else {
        tdPerm.textContent = sh.permission;
      }
      tr.appendChild(tdPerm);

      var tdStatus = document.createElement("td");
      var badge = document.createElement("span");
      badge.className = sh.active ? "badge badge-success" : "badge badge-neutral";
      badge.textContent = sh.active ? "Active" : "Revoked";
      tdStatus.appendChild(badge);
      tr.appendChild(tdStatus);

      var tdManage = document.createElement("td");
      if (sh.active) {
        var revokeBtn = document.createElement("button");
        revokeBtn.type = "button";
        revokeBtn.className = "btn btn-danger btn-sm";
        revokeBtn.textContent = "Revoke";
        revokeBtn.addEventListener("click", async function () {
          revokeBtn.disabled = true;
          try {
            await window.TrustVault.apiFetch(
              "/api/documents/" + encodeURIComponent(docId) + "/shares/" + encodeURIComponent(sh.recipient_id),
              { method: "DELETE" }
            );
            showShareFeedback("Access revoked immediately.", false);
            window.TrustVault.showToast("Access revoked.", "success");
            await refreshShares(docId);
          } catch (err) {
            showShareFeedback(err.message, true);
            revokeBtn.disabled = false;
          }
        });
        tdManage.appendChild(revokeBtn);
      } else {
        var regrantBtn = document.createElement("button");
        regrantBtn.type = "button";
        regrantBtn.className = "btn btn-secondary btn-sm";
        regrantBtn.textContent = "Re-grant";
        regrantBtn.addEventListener("click", async function () {
          regrantBtn.disabled = true;
          try {
            await window.TrustVault.apiFetch(
              "/api/documents/" + encodeURIComponent(docId) + "/shares",
              {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                  recipient_id: sh.recipient_id,
                  permission: sh.permission || "view"
                })
              }
            );
            showShareFeedback("Access restored.", false);
            window.TrustVault.showToast("Access re-granted.", "success");
            await refreshShares(docId);
          } catch (err) {
            showShareFeedback(err.message, true);
            regrantBtn.disabled = false;
          }
        });
        tdManage.appendChild(regrantBtn);
      }
      tr.appendChild(tdManage);

      sharesTbody.appendChild(tr);
    });
  }

  filterButtons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      currentShareFilter = btn.getAttribute("data-share-filter") || "all";
      filterButtons.forEach(function (other) {
        other.classList.toggle("active", other === btn);
      });
      if (docIdInput && docIdInput.value) {
        renderSharesTable(docIdInput.value, latestShares);
      }
    });
  });

  if (shareAllTeamBtn) {
    shareAllTeamBtn.addEventListener("click", async function () {
      var docId = docIdInput ? docIdInput.value : "";
      if (!docId || latestUnsharedColleagues.length === 0) return;
      shareAllTeamBtn.disabled = true;
      try {
        await Promise.all(latestUnsharedColleagues.map(function (member) {
          return window.TrustVault.apiFetch("/api/documents/" + encodeURIComponent(docId) + "/shares", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ recipient_id: member.id, permission: "view" })
          });
        }));
        showShareFeedback("View access granted to all listed colleagues.", false);
        window.TrustVault.showToast("Shared with all colleagues.", "success");
        await refreshShares(docId);
      } catch (err) {
        showShareFeedback(err.message, true);
        shareAllTeamBtn.disabled = false;
      }
    });
  }

  if (revokeAllSharesBtn) {
    revokeAllSharesBtn.addEventListener("click", async function () {
      var docId = docIdInput ? docIdInput.value : "";
      var activeShares = latestShares.filter(function (s) { return s.active; });
      if (!docId || activeShares.length === 0) return;
      revokeAllSharesBtn.disabled = true;
      try {
        await Promise.all(activeShares.map(function (sh) {
          return window.TrustVault.apiFetch(
            "/api/documents/" + encodeURIComponent(docId) + "/shares/" + encodeURIComponent(sh.recipient_id),
            { method: "DELETE" }
          );
        }));
        showShareFeedback("All active shares revoked immediately.", false);
        window.TrustVault.showToast("Revoked all active shares.", "success");
        await refreshShares(docId);
      } catch (err) {
        showShareFeedback(err.message, true);
        revokeAllSharesBtn.disabled = false;
      }
    });
  }

  async function refreshShares(docId) {
    sharesTbody.textContent = "";
    try {
      var results = await Promise.all([
        window.TrustVault.apiFetch("/api/documents/" + encodeURIComponent(docId) + "/shares"),
        window.TrustVault.apiFetch("/api/users/team-members")
      ]);
      var res = results[0];
      var colleagueData = results[1] || {};
      var shares = res.shares || [];
      latestShares = shares;
      var activeShareByRecipient = {};
      shares.forEach(function (s) {
        if (s.active) activeShareByRecipient[s.recipient_id] = s.permission || "view";
      });

      renderTeamMembers(docId, colleagueData, activeShareByRecipient);
      renderSharesTable(docId, shares);
    } catch (err) {
      showShareFeedback(err.message, true);
    }
  }

  document.querySelectorAll(".js-open-share").forEach(function (btn) {
    btn.addEventListener("click", async function () {
      var docId = btn.getAttribute("data-doc-id");
      var docName = btn.getAttribute("data-doc-name") || "";
      if (docIdInput) docIdInput.value = docId;
      if (docNameLabel) docNameLabel.textContent = docName;
      if (searchInput) searchInput.value = "";
      if (recipientIdInput) recipientIdInput.value = "";
      if (searchDropdown) searchDropdown.style.display = "none";
      if (teamFilterInput) teamFilterInput.value = "";
      currentShareFilter = "all";
      filterButtons.forEach(function (other) {
        other.classList.toggle("active", other.getAttribute("data-share-filter") === "all");
      });
      if (permissionSelect) {
        permissionSelect.value = "view";
        syncPermPills("view");
      }
      if (shareFeedback) shareFeedback.style.display = "none";
      if (manageFeedback) manageFeedback.style.display = "none";
      if (manageModal) manageModal.classList.remove("open");
      modal.classList.add("open");
      await refreshShares(docId);
    });
  });

  if (openManageFromShareBtn && manageModal) {
    openManageFromShareBtn.addEventListener("click", async function () {
      var docId = docIdInput ? docIdInput.value : "";
      var docName = docNameLabel ? docNameLabel.textContent : "";
      if (manageDocNameLabel) manageDocNameLabel.textContent = docName;
      currentShareFilter = "all";
      filterButtons.forEach(function (other) {
        other.classList.toggle("active", other.getAttribute("data-share-filter") === "all");
      });
      if (shareFeedback) shareFeedback.style.display = "none";
      if (manageFeedback) manageFeedback.style.display = "none";
      modal.classList.remove("open");
      manageModal.classList.add("open");
      if (docId) await refreshShares(docId);
    });
  }

  if (backToShareBtn && manageModal) {
    backToShareBtn.addEventListener("click", async function () {
      var docId = docIdInput ? docIdInput.value : "";
      if (shareFeedback) shareFeedback.style.display = "none";
      if (manageFeedback) manageFeedback.style.display = "none";
      manageModal.classList.remove("open");
      modal.classList.add("open");
      if (docId) await refreshShares(docId);
    });
  }

  if (closeBtn) {
    closeBtn.addEventListener("click", function () {
      modal.classList.remove("open");
      window.location.reload();
    });
  }

  if (closeManageBtn && manageModal) {
    closeManageBtn.addEventListener("click", function () {
      manageModal.classList.remove("open");
      window.location.reload();
    });
  }

  var isOrgAccount = modal.getAttribute("data-is-org") === "1";

  if (searchInput) {
    searchInput.addEventListener("input", function () {
      recipientIdInput.value = "";
      if (!isOrgAccount) {
        searchDropdown.style.display = "none";
        return;
      }
      var q = searchInput.value.trim();
      if (searchTimer) clearTimeout(searchTimer);
      if (q.length < 2) {
        searchDropdown.style.display = "none";
        return;
      }
      searchTimer = setTimeout(async function () {
        try {
          var res = await window.TrustVault.apiFetch("/api/users/search?q=" + encodeURIComponent(q));
          var users = res.users || [];
          searchDropdown.textContent = "";
          if (users.length === 0) {
            searchDropdown.style.display = "none";
            return;
          }
          users.forEach(function (u) {
            var item = document.createElement("div");
            item.className = "search-item";
            item.textContent = u.name + " (" + u.email + ")";
            item.addEventListener("click", function () {
              searchInput.value = u.email;
              recipientIdInput.value = u.id;
              searchDropdown.style.display = "none";
            });
            searchDropdown.appendChild(item);
          });
          searchDropdown.style.display = "block";
        } catch (_err) {
          searchDropdown.style.display = "none";
        }
      }, 220);
    });
  }

  if (grantForm) {
    grantForm.addEventListener("submit", async function (e) {
      e.preventDefault();
      var docId = docIdInput.value;
      var payload = {
        permission: permissionSelect.value
      };
      if (recipientIdInput.value) {
        payload.recipient_id = recipientIdInput.value;
      } else {
        payload.recipient_email = searchInput.value.trim();
      }

      try {
        await window.TrustVault.apiFetch("/api/documents/" + encodeURIComponent(docId) + "/shares", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload)
        });
        showShareFeedback("Access granted successfully.", false);
        window.TrustVault.showToast("Document shared.", "success");
        searchInput.value = "";
        recipientIdInput.value = "";
        await refreshShares(docId);
      } catch (err) {
        showShareFeedback(err.message, true);
      }
    });
  }
})();
