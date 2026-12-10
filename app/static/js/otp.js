(function () {
  "use strict";

  var form = document.getElementById("otp-verify-form");
  if (!form) return;

  var boxes = Array.prototype.slice.call(form.querySelectorAll(".otp-box"));
  var verifyBtn = document.getElementById("otp-verify-btn");
  var resendBtn = document.getElementById("resend-otp-btn");
  var countdownSpan = document.getElementById("resend-countdown");
  var stateBadge = document.getElementById("otp-state-badge");
  var feedback = document.getElementById("otp-feedback");

  var email = form.getAttribute("data-email") || "";
  var cooldown = parseInt(form.getAttribute("data-cooldown") || "60", 10);
  var timer = null;

  function getCsrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") : "";
  }

  function setStatus(badgeText, badgeClass, message, alertType) {
    if (stateBadge) {
      stateBadge.textContent = badgeText;
      stateBadge.className = "badge " + badgeClass;
    }
    if (feedback && message) {
      feedback.textContent = message;
      feedback.className = "alert " + (alertType === "success" ? "alert-success" : "alert-error");
      feedback.style.display = "block";
    } else if (feedback && !message) {
      feedback.style.display = "none";
    }
  }

  function startCooldown(seconds) {
    if (timer) clearInterval(timer);
    var remaining = seconds;
    resendBtn.disabled = true;
    resendBtn.textContent = "Resend code (" + remaining + "s)";
    timer = setInterval(function () {
      remaining -= 1;
      if (remaining <= 0) {
        clearInterval(timer);
        resendBtn.disabled = false;
        resendBtn.textContent = "Resend code";
        if (stateBadge && stateBadge.textContent === "OTP Sent") {
          stateBadge.textContent = "Resend Available";
        }
      } else {
        resendBtn.textContent = "Resend code (" + remaining + "s)";
      }
    }, 1000);
  }

  startCooldown(cooldown);
  if (boxes[0]) boxes[0].focus();

  boxes.forEach(function (box, idx) {
    box.addEventListener("input", function () {
      var val = box.value.replace(/\D/g, "");
      box.value = val ? val[0] : "";
      if (box.value && idx < boxes.length - 1) {
        boxes[idx + 1].focus();
      }
    });

    box.addEventListener("keydown", function (e) {
      if (e.key === "Backspace" && !box.value && idx > 0) {
        boxes[idx - 1].focus();
      }
    });

    box.addEventListener("paste", function (e) {
      e.preventDefault();
      var pasted = (e.clipboardData || window.clipboardData).getData("text").replace(/\D/g, "").slice(0, 6);
      if (!pasted) return;
      pasted.split("").forEach(function (digit, i) {
        if (boxes[i]) boxes[i].value = digit;
      });
      var nextIdx = Math.min(pasted.length, boxes.length - 1);
      if (boxes[nextIdx]) boxes[nextIdx].focus();
    });
  });

  form.addEventListener("submit", async function (e) {
    e.preventDefault();
    var code = boxes.map(function (b) { return b.value; }).join("");
    if (code.length !== 6) {
      setStatus("Invalid OTP", "badge-warning", "Please enter all 6 digits.", "error");
      return;
    }

    verifyBtn.disabled = true;
    verifyBtn.textContent = "Verifying...";
    setStatus("Verifying", "badge-info", "", "");

    try {
      var res = await fetch("/api/auth/verify-otp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Accept": "application/json",
          "X-CSRF-Token": getCsrfToken()
        },
        credentials: "same-origin",
        body: JSON.stringify({ email: email, otp: code })
      });
      var data = await res.json();
      if (!res.ok) {
        var msg = (data && data.error) || "Verification failed.";
        var label = msg.toLowerCase().indexOf("expired") !== -1
          ? "Expired OTP"
          : (res.status === 429 ? "Too Many Attempts" : "Invalid OTP");
        setStatus(label, "badge-danger", msg, "error");
        verifyBtn.disabled = false;
        verifyBtn.textContent = "Verify Email & Continue";
        return;
      }

      setStatus("Verified", "badge-success", data.message || "Email verified!", "success");
      setTimeout(function () {
        window.location.href = data.redirect_to || "/login?registered=1";
      }, 600);
    } catch (err) {
      setStatus("Network Error", "badge-danger", err.message, "error");
      verifyBtn.disabled = false;
      verifyBtn.textContent = "Verify Email & Continue";
    }
  });

  resendBtn.addEventListener("click", async function () {
    resendBtn.disabled = true;
    setStatus("Sending OTP", "badge-info", "", "");
    try {
      var res = await fetch("/api/auth/resend-otp", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Accept": "application/json",
          "X-CSRF-Token": getCsrfToken()
        },
        credentials: "same-origin",
        body: JSON.stringify({ email: email })
      });
      var data = await res.json();
      if (!res.ok) {
        setStatus("Limit Reached", "badge-warning", (data && data.error) || "Please wait.", "error");
        return;
      }
      setStatus("OTP Sent", "badge-info", data.message, "success");
      startCooldown(data.cooldown_seconds || 60);
    } catch (err) {
      setStatus("Error", "badge-danger", err.message, "error");
      resendBtn.disabled = false;
    }
  });
})();
