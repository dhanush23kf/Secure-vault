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
