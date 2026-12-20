// Backups page: open the restore dialog, confirm deletions, and show that a backup is being made.
(function () {
  var dialog = document.getElementById("restore-dialog");
  if (dialog && dialog.showModal) {
    dialog.showModal();
    dialog.addEventListener("cancel", function () { location.href = "/backups"; });
    var input = dialog.querySelector("input[name=confirm]");
    if (input) input.focus();
  } else if (dialog) {
    dialog.setAttribute("open", "");
  }

  document.querySelectorAll("form.confirm-delete").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (!confirm("Delete the backup " + form.dataset.name + "? It can't be undone.")) event.preventDefault();
    });
  });

  var create = document.getElementById("backup-form");
  if (create) {
    create.addEventListener("submit", function () {
      var button = create.querySelector("button[type=submit]");
      button.disabled = true;
      button.textContent = "Creating backup…";
    });
  }
  var restore = document.querySelector(".restore-form");
  if (restore) {
    restore.addEventListener("submit", function () {
      var button = restore.querySelector("button[type=submit]");
      setTimeout(function () { button.disabled = true; button.textContent = "Restoring…"; }, 0);
    });
  }
})();
