(function () {
  "use strict";

  var uploadForm = document.getElementById("upload-form");
  var fileInput = document.getElementById("document-file-input");
  var uploadBtn = document.getElementById("upload-submit-btn");
  var uploadFeedback = document.getElementById("upload-feedback");

  if (uploadForm && fileInput) {
    uploadForm.addEventListener("dragover", function (e) {
      e.preventDefault();
      uploadForm.classList.add("dragover");
    });
    uploadForm.addEventListener("dragleave", function () {
      uploadForm.classList.remove("dragover");
    });
    uploadForm.addEventListener("drop", function (e) {
      e.preventDefault();
      uploadForm.classList.remove("dragover");
      if (e.dataTransfer && e.dataTransfer.files.length > 0) {
        fileInput.files = e.dataTransfer.files;
      }
    });

    uploadForm.addEventListener("submit", async function (e) {
      e.preventDefault();
      if (!fileInput.files || fileInput.files.length === 0) {
        window.TrustVault.showToast("Please choose a file first.", "error");
        return;
      }
      var formData = new FormData();
      formData.append("file", fileInput.files[0]);

      uploadBtn.disabled = true;
      uploadBtn.textContent = "Uploading...";
      if (uploadFeedback) uploadFeedback.style.display = "none";

      try {
        var res = await window.TrustVault.apiFetch("/api/documents/upload", {
          method: "POST",
          body: formData
        });
        window.TrustVault.showToast(res.message || "Uploaded.", "success");
        window.location.reload();
      } catch (err) {
        if (uploadFeedback) {
          uploadFeedback.className = "alert alert-error";
          uploadFeedback.textContent = err.message;
          uploadFeedback.style.display = "block";
        }
        window.TrustVault.showToast(err.message, "error");
      } finally {
        uploadBtn.disabled = false;
        uploadBtn.textContent = "Upload Securely";
      }
    });
  }

  // Rename document modal & actions
  var renameModal = document.getElementById("rename-doc-modal");
  var renameForm = document.getElementById("rename-doc-form");
  var renameDocIdInput = document.getElementById("rename-doc-id");
  var renameFilenameInput = document.getElementById("rename-doc-input");
  var renameExtBadge = document.getElementById("rename-doc-ext");
  var renameFeedback = document.getElementById("rename-feedback");
  var closeRenameBtn = document.getElementById("close-rename-modal");

  document.querySelectorAll(".js-rename-doc").forEach(function (btn) {
    btn.addEventListener("click", function () {
      if (!renameModal || !renameDocIdInput || !renameFilenameInput) return;
      var docId = btn.getAttribute("data-doc-id") || "";
      var docName = btn.getAttribute("data-doc-name") || "";
      var docExt = (btn.getAttribute("data-doc-ext") || "").toLowerCase();
      var baseName = docName;
      if (docExt && docName.toLowerCase().endsWith("." + docExt)) {
        baseName = docName.slice(0, -(docExt.length + 1));
      }
      renameDocIdInput.value = docId;
      renameFilenameInput.value = baseName;
      if (renameExtBadge) {
        renameExtBadge.textContent = docExt ? ("." + docExt) : "";
        renameExtBadge.style.display = docExt ? "inline-flex" : "none";
      }
      if (renameFeedback) renameFeedback.style.display = "none";
      renameModal.classList.add("open");
      renameFilenameInput.focus();
      renameFilenameInput.select();
    });
  });

  if (closeRenameBtn && renameModal) {
    closeRenameBtn.addEventListener("click", function () {
      renameModal.classList.remove("open");
    });
  }

  if (renameForm) {
    renameForm.addEventListener("submit", async function (e) {
      e.preventDefault();
      var docId = renameDocIdInput.value;
      var newName = renameFilenameInput.value.trim();
      if (!docId || !newName) return;
      var submitBtn = document.getElementById("rename-save-btn") || renameForm.querySelector('button[type="submit"]');
      if (renameFeedback) renameFeedback.style.display = "none";
      if (submitBtn) submitBtn.disabled = true;
      try {
        var res = await window.TrustVault.apiFetch("/api/documents/" + encodeURIComponent(docId), {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ filename: newName })
        });
        var updatedName = (res.document && res.document.filename) || newName;
        var row = document.querySelector('tr[data-doc-row="' + docId + '"]');
        if (row) {
          var nameEl = row.querySelector(".js-doc-filename");
          if (nameEl) nameEl.textContent = updatedName;
          row.querySelectorAll("[data-doc-name]").forEach(function (el) {
            el.setAttribute("data-doc-name", updatedName);
          });
        }
        renameModal.classList.remove("open");
        window.TrustVault.showToast("Document renamed.", "success");
      } catch (err) {
        if (renameFeedback) {
          renameFeedback.className = "alert alert-error";
          renameFeedback.textContent = err.message;
          renameFeedback.style.display = "block";
        }
        window.TrustVault.showToast(err.message, "error");
      } finally {
        if (submitBtn) submitBtn.disabled = false;
      }
    });
  }

  // Delete document actions
  document.querySelectorAll(".js-delete-doc").forEach(function (btn) {
    btn.addEventListener("click", async function () {
      var docId = btn.getAttribute("data-doc-id");
      var docName = btn.getAttribute("data-doc-name") || "this document";
      if (!window.confirm("Permanently delete \"" + docName + "\" and revoke all shares?")) {
        return;
      }
      btn.disabled = true;
      try {
        await window.TrustVault.apiFetch("/api/documents/" + encodeURIComponent(docId), {
          method: "DELETE"
        });
        var row = document.querySelector('tr[data-doc-row="' + docId + '"]');
        if (row && row.parentNode) row.parentNode.removeChild(row);
        window.TrustVault.showToast("Document deleted securely.", "success");
      } catch (err) {
        window.TrustVault.showToast(err.message, "error");
        btn.disabled = false;
      }
    });
  });

  // Safe Document Viewer Loader
  var viewerContainer = document.getElementById("viewer-container");
  if (viewerContainer) {
    var docId = viewerContainer.getAttribute("data-document-id");
    (async function loadPreview() {
      try {
        var data = await window.TrustVault.apiFetch("/api/documents/" + encodeURIComponent(docId) + "/view");
        var preview = data.preview;
        viewerContainer.textContent = "";

        if (preview.preview_type === "pages") {
          var total = preview.max_preview_pages || 1;
          for (var p = 1; p <= total; p++) {
            var img = document.createElement("img");
            img.className = "viewer-page-img";
            img.alt = "Page " + p;
            img.decoding = "async";
            if (p > 2) img.loading = "lazy";
            img.src = "/api/documents/" + encodeURIComponent(docId) + "/view/page/" + p;
            viewerContainer.appendChild(img);
          }
        } else if (preview.preview_type === "text") {
          var pre = document.createElement("pre");
          pre.className = "viewer-text-surface";
          pre.textContent = preview.content || "";
          viewerContainer.appendChild(pre);
        } else if (preview.preview_type === "docx") {
          var surface = document.createElement("div");
          surface.className = "viewer-office-surface";
          (preview.paragraphs || []).forEach(function (para) {
            var pEl = document.createElement("p");
            pEl.textContent = para;
            surface.appendChild(pEl);
          });
          (preview.tables || []).forEach(function (tblData) {
            var tbl = document.createElement("table");
            tbl.className = "data-table";
            tbl.style.marginBottom = "1rem";
            tblData.forEach(function (row) {
              var tr = document.createElement("tr");
              row.forEach(function (cell) {
                var td = document.createElement("td");
                td.textContent = cell;
                tr.appendChild(td);
              });
              tbl.appendChild(tr);
            });
            surface.appendChild(tbl);
          });
          viewerContainer.appendChild(surface);
        } else if (preview.preview_type === "xlsx") {
          var xlSurface = document.createElement("div");
          xlSurface.className = "viewer-office-surface";
          (preview.sheets || []).forEach(function (sheet) {
            var h = document.createElement("h3");
            h.textContent = "Sheet: " + sheet.name;
            xlSurface.appendChild(h);
            var tbl = document.createElement("table");
            tbl.className = "data-table";
            tbl.style.marginBottom = "1.25rem";
            (sheet.rows || []).forEach(function (row) {
              var tr = document.createElement("tr");
              row.forEach(function (val) {
                var td = document.createElement("td");
                td.textContent = val;
                tr.appendChild(td);
              });
              tbl.appendChild(tr);
            });
            xlSurface.appendChild(tbl);
          });
          viewerContainer.appendChild(xlSurface);
        } else if (preview.preview_type === "pptx") {
          var pptSurface = document.createElement("div");
          pptSurface.className = "viewer-office-surface";
          (preview.slides || []).forEach(function (slide) {
            var card = document.createElement("div");
            card.style.border = "1px solid #cbd5e1";
            card.style.borderRadius = "8px";
            card.style.padding = "1rem";
            card.style.marginBottom = "1rem";
            var title = document.createElement("h4");
            title.style.margin = "0 0 0.5rem";
            title.textContent = "Slide " + slide.slide_number;
            card.appendChild(title);
            (slide.texts || []).forEach(function (t) {
              var p = document.createElement("p");
              p.style.margin = "0.25rem 0";
              p.textContent = t;
              card.appendChild(p);
            });
            pptSurface.appendChild(card);
          });
          viewerContainer.appendChild(pptSurface);
        }
      } catch (err) {
        viewerContainer.textContent = "";
        var errBox = document.createElement("div");
        errBox.className = "alert alert-error";
        errBox.textContent = "Unable to load preview: " + err.message;
        viewerContainer.appendChild(errBox);
      }
    })();
  }
})();
