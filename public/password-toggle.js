document.addEventListener("DOMContentLoaded", () => {
  const passwordInputs = document.querySelectorAll('input[type="password"]');
  if (!passwordInputs.length) return;

  // Scoped styles so existing form button rules do not stretch the eye icon
  const style = document.createElement("style");
  style.textContent = `
    .pw-toggle-wrapper {
      position: relative;
      display: flex;
      align-items: center;
      width: 100%;
    }
    .pw-toggle-wrapper input {
      width: 100% !important;
      padding-right: 42px !important;
      box-sizing: border-box !important;
    }
    .pw-toggle-btn {
      position: absolute !important;
      right: 12px !important;
      top: 50% !important;
      transform: translateY(-50%) !important;
      z-index: 5 !important;
      display: inline-flex !important;
      align-items: center !important;
      justify-content: center !important;
      width: auto !important;
      min-width: 0 !important;
      height: auto !important;
      min-height: 0 !important;
      padding: 4px !important;
      margin: 0 !important;
      background: transparent !important;
      border: none !important;
      box-shadow: none !important;
      color: #64748b !important;
      cursor: pointer !important;
    }
    .pw-toggle-btn:hover {
      color: #0f172a !important;
    }
    .pw-toggle-btn svg {
      display: block;
      pointer-events: none;
    }
  `;
  document.head.appendChild(style);

  const eyeIcon = `
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path>
      <circle cx="12" cy="12" r="3"></circle>
    </svg>
  `;

  const eyeOffIcon = `
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"></path>
      <line x1="1" y1="1" x2="23" y2="23"></line>
    </svg>
  `;

  passwordInputs.forEach((input) => {
    if (
      input.parentElement &&
      input.parentElement.classList.contains("pw-toggle-wrapper")
    ) {
      return;
    }

    const wrapper = document.createElement("div");
    wrapper.className = "pw-toggle-wrapper";
    input.parentNode.insertBefore(wrapper, input);
    wrapper.appendChild(input);

    const toggleBtn = document.createElement("button");
    toggleBtn.type = "button";
    toggleBtn.className = "pw-toggle-btn";
    toggleBtn.setAttribute("aria-label", "Show password");
    toggleBtn.innerHTML = eyeIcon;

    toggleBtn.addEventListener("click", (e) => {
      e.preventDefault();
      const isHidden = input.type === "password";
      input.type = isHidden ? "text" : "password";
      toggleBtn.innerHTML = isHidden ? eyeOffIcon : eyeIcon;
      toggleBtn.setAttribute(
        "aria-label",
        isHidden ? "Hide password" : "Show password",
      );
    });

    wrapper.appendChild(toggleBtn);
  });
});
