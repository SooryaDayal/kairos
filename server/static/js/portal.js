for (const button of document.querySelectorAll("[data-copy]")) {
  if (!navigator.clipboard) continue;
  button.hidden = false;
  button.addEventListener("click", async () => {
    const source = document.getElementById(button.dataset.copy);
    const status = button.closest("details").querySelector(".copy-status");
    try {
      await navigator.clipboard.writeText(source.value);
      status.textContent = "Copied. Clear your clipboard after setup.";
    } catch {
      source.focus();
      source.select();
      status.textContent = "Copy the selected text using your keyboard.";
    }
  });
}
