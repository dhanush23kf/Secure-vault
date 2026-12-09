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

  var searchTimer = null;

  function showShareFeedback(msg, isError) {
    if (!shareFeedback) return;
    shareFeedback.className = isError ? "alert alert-error" : "alert alert-success";
    shareFeedback.textContent = msg;
    shareFeedback.style.display = "block";
  }

  function renderTeamMembers(docId, colleagueData, activeRecipientIds) {
    if (!teamSection || !teamTbody) return;
    teamTbody.textContent = "";

    var teamMembers = colleagueData.team_members || [];
    var orgMembers = colleagueData.org_members || [];
    var allColleagues = teamMembers.concat(orgMembers);

    if (allColleagues.length === 0) {
      teamSection.style.display = "none";
      return;
    }

    if (teamHeading) {
      teamHeading.textContent = colleagueData.team_name
        ? ("Members in " + colleagueData.team_name + " & Organisation")
        : "Organisation Members";
    }
    teamSection.style.display = "block";

    allColleagues.forEach(function (member) {
      var tr = document.createElement("tr");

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

      var alreadyShared = activeRecipientIds.indexOf(member.id) !== -1;

      var tdPerm = document.createElement("td");
      var permSel = document.createElement("select");
      permSel.className = "form-control";
      permSel.style.padding = "0.25rem 0.45rem";
      permSel.style.fontSize = "0.82rem";
      permSel.disabled = alreadyShared;
      [
        { value: "view", label: "View only" },
        { value: "download", label: "Download" }
      ].forEach(function (optInfo) {
        var opt = document.createElement("option");
        opt.value = optInfo.value;
        opt.textContent = optInfo.label;
        permSel.appendChild(opt);
      });
      tdPerm.appendChild(permSel);
      tr.appendChild(tdPerm);

      var tdAct = document.createElement("td");
      var grantBtn = document.createElement("button");
      grantBtn.type = "button";
      grantBtn.className = alreadyShared ? "btn btn-secondary btn-sm" : "btn btn-primary btn-sm";
      grantBtn.textContent = alreadyShared ? "Shared" : "Grant";
      grantBtn.disabled = alreadyShared;
      grantBtn.addEventListener("click", async function () {
        grantBtn.disabled = true;
        try {
          await window.TrustVault.apiFetch("/api/documents/" + encodeURIComponent(docId) + "/shares", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              recipient_id: member.id,
              permission: permSel.value
            })
          });
          showShareFeedback("Access granted to " + member.name + " (" + permSel.value + ").", false);
          window.TrustVault.showToast("Document shared with " + member.name + ".", "success");
          await refreshShares(docId);
        } catch (err) {
          showShareFeedback(err.message, true);
          grantBtn.disabled = false;
        }
      });
      tdAct.appendChild(grantBtn);
      tr.appendChild(tdAct);

      teamTbody.appendChild(tr);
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
      var activeRecipientIds = shares.filter(function (s) { return s.active; }).map(function (s) { return s.recipient_id; });

      renderTeamMembers(docId, colleagueData, activeRecipientIds);

      if (shares.length === 0) {
        var emptyRow = document.createElement("tr");
        var td = document.createElement("td");
        td.colSpan = 4;
        td.textContent = "No sharing history for this document.";
        td.style.color = "var(--text-muted)";
        emptyRow.appendChild(td);
        sharesTbody.appendChild(emptyRow);
        return;
      }

      shares.forEach(function (sh) {
        var tr = document.createElement("tr");

        var tdRec = document.createElement("td");
        tdRec.textContent = sh.recipient ? (sh.recipient.name + " (" + sh.recipient.email + ")") : sh.recipient_id;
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
          tdManage.textContent = "—";
        }
        tr.appendChild(tdManage);

        sharesTbody.appendChild(tr);
      });
    } catch (err) {
      showShareFeedback(err.message, true);
    }
  }

  document.querySelectorAll(".js-open-share").forEach(function (btn) {
    btn.addEventListener("click", async function () {
      var docId = btn.getAttribute("data-doc-id");
      var docName = btn.getAttribute("data-doc-name") || "";
      docIdInput.value = docId;
      docNameLabel.textContent = docName;
      searchInput.value = "";
      recipientIdInput.value = "";
      searchDropdown.style.display = "none";
      if (shareFeedback) shareFeedback.style.display = "none";
      modal.classList.add("open");
      await refreshShares(docId);
    });
  });

  if (closeBtn) {
    closeBtn.addEventListener("click", function () {
      modal.classList.remove("open");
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
