document.addEventListener("DOMContentLoaded", function () {
  // Password visibility toggles (CSP-safe: no inline handlers)
  document.querySelectorAll("[data-toggle-password]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      const targetId = btn.getAttribute("data-toggle-password");
      const input = document.getElementById(targetId);
      if (!input) return;
      const icon = btn.querySelector("i");
      if (input.type === "password") {
        input.type = "text";
        if (icon) {
          icon.classList.remove("bi-eye");
          icon.classList.add("bi-eye-slash");
        }
      } else {
        input.type = "password";
        if (icon) {
          icon.classList.remove("bi-eye-slash");
          icon.classList.add("bi-eye");
        }
      }
    });
  });

  // Live password strength indicator
  const pwdInput = document.querySelector("[data-password-strength]");
  const meterBar = document.getElementById("passwordStrengthBar");
  const meterLabel = document.getElementById("passwordStrengthLabel");

  if (pwdInput && meterBar && meterLabel) {
    const reqs = {
      length: document.getElementById("req-length"),
      upper: document.getElementById("req-upper"),
      lower: document.getElementById("req-lower"),
      number: document.getElementById("req-number"),
      special: document.getElementById("req-special"),
    };

    const setReqState = function (el, passed) {
      if (!el) return;
      const icon = el.querySelector("i");
      el.classList.toggle("text-success", passed);
      el.classList.toggle("text-muted", !passed);
      if (icon) {
        icon.classList.toggle("bi-check-circle-fill", passed);
        icon.classList.toggle("bi-circle", !passed);
      }
    };

    pwdInput.addEventListener("input", function () {
      const val = pwdInput.value || "";
      const checks = {
        length: val.length >= 8,
        upper: /[A-Z]/.test(val),
        lower: /[a-z]/.test(val),
        number: /\d/.test(val),
        special: /[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>/?`~]/.test(val),
      };

      let score = 0;
      Object.keys(checks).forEach(function (key) {
        if (checks[key]) score += 1;
        setReqState(reqs[key], checks[key]);
      });

      const pct = (score / 5) * 100;
      meterBar.style.width = pct + "%";

      if (val.length === 0) {
        meterBar.style.backgroundColor = "#e2e8f0";
        meterLabel.textContent = "Enter a strong password";
        meterLabel.className = "small text-muted";
      } else if (score <= 2) {
        meterBar.style.backgroundColor = "#dc2626";
        meterLabel.textContent = "Weak";
        meterLabel.className = "small text-danger fw-semibold";
      } else if (score <= 4) {
        meterBar.style.backgroundColor = "#d97706";
        meterLabel.textContent = "Moderate";
        meterLabel.className = "small text-warning fw-semibold";
      } else {
        meterBar.style.backgroundColor = "#059669";
        meterLabel.textContent = "Strong";
        meterLabel.className = "small text-success fw-semibold";
      }
    });
  }

  // Confirmation prompt for destructive forms (CSP-safe)
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      const msg = form.getAttribute("data-confirm");
      if (msg && !window.confirm(msg)) {
        event.preventDefault();
      }
    });
  });

  // Auto-dismiss non-danger flash messages after 6 seconds
  document.querySelectorAll(".alert[data-autodismiss='true']").forEach(function (alertEl) {
    window.setTimeout(function () {
      const bsAlert = bootstrap.Alert.getOrCreateInstance(alertEl);
      bsAlert.close();
    }, 6000);
  });
});
