(() => {
  let acknowledged = false;
  let pendingSetup = false;

  function refreshSetupGate() {
    pendingSetup = Boolean(document.querySelector('#app-setup[data-pending="true"]'));
    document.body.classList.toggle("app-setup-pending", pendingSetup);
  }

  document.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-copy-target]");
    if (!button) return;

    const input = document.getElementById(button.dataset.copyTarget);
    if (!input) return;
    const status = document.getElementById(input.id.replace("client-secret-", "secret-copy-status-"));
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(input.value);
      } else {
        input.focus();
        input.select();
        if (!document.execCommand("copy")) throw new Error("Copy command failed");
      }
      if (status) status.textContent = "Copied. Save the secret now; it will not be available again.";
    } catch {
      input.focus();
      input.select();
      if (status) status.textContent = "Select the highlighted secret and copy it now.";
    }
  });

  document.addEventListener("submit", (event) => {
    if (event.target.matches("[data-setup-ack]")) acknowledged = true;
  });

  document.body.addEventListener("htmx:afterOnLoad", (event) => {
    if (event.detail.xhr.getResponseHeader("HX-Redirect")) acknowledged = true;
    else if (pendingSetup) acknowledged = false;
  });

  window.addEventListener("beforeunload", (event) => {
    if (pendingSetup && !acknowledged) {
      event.preventDefault();
      event.returnValue = "";
    }
  });

  refreshSetupGate();
  new MutationObserver(refreshSetupGate).observe(document.body, { childList: true, subtree: true });
})();
