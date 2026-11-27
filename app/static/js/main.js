document.addEventListener("DOMContentLoaded", () => {
  const passwordInput = document.querySelector("[data-password-strength]");
  const strengthFill = document.getElementById("password-strength-fill");
  const strengthLabel = document.getElementById("password-strength-label");

  if (passwordInput && strengthFill && strengthLabel) {
    const evaluateStrength = (value) => {
      let score = 0;
      if (value.length >= 12) score += 1;
      if (/[A-Z]/.test(value)) score += 1;
      if (/[a-z]/.test(value)) score += 1;
      if (/[0-9]/.test(value)) score += 1;
      if (/[!@#$%^&*()\-_=+\[\]{}|;:,.<>?/\\~`]/.test(value)) score += 1;

      const pct = (score / 5) * 100;
      strengthFill.style.width = `${pct}%`;

      if (!value) {
        strengthFill.style.backgroundColor = "#1e2d4a";
        strengthLabel.textContent = "Minimum 12 chars with upper, lower, number & symbol";
      } else if (score <= 2) {
        strengthFill.style.backgroundColor = "#ef4444";
        strengthLabel.textContent = "Weak — add length and missing character types";
      } else if (score <= 4) {
        strengthFill.style.backgroundColor = "#f59e0b";
        strengthLabel.textContent = "Moderate — almost meets all vault requirements";
      } else {
        strengthFill.style.backgroundColor = "#10b981";
        strengthLabel.textContent = "Strong — meets SecureVault complexity policy";
      }
    };

    passwordInput.addEventListener("input", (event) => {
      evaluateStrength(event.target.value);
    });
  }

  document.querySelectorAll("[data-toggle-password]").forEach((button) => {
    button.addEventListener("click", () => {
      const targetId = button.getAttribute("data-toggle-password");
      const input = document.getElementById(targetId);
      if (!input) return;
      const isPassword = input.type === "password";
      input.type = isPassword ? "text" : "password";
      button.textContent = isPassword ? "Hide" : "Show";
      button.setAttribute("aria-label", isPassword ? "Hide password" : "Show password");
    });
  });

  const noteBodyInput = document.querySelector("[data-char-counter]");
  const charCountLabel = document.getElementById("note-char-count");
  if (noteBodyInput && charCountLabel) {
    const updateCount = () => {
      const len = noteBodyInput.value.length;
      charCountLabel.textContent = `${len.toLocaleString()} / 20,000 characters`;
    };
    updateCount();
    noteBodyInput.addEventListener("input", updateCount);
  }

  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      const message = form.getAttribute("data-confirm");
      if (message && !window.confirm(message)) {
        event.preventDefault();
      }
    });
  });
});
