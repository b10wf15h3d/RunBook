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

  // Upload a backup zip as the raw request body, with progress, then go to the page that lists it.
  var upload = document.getElementById("upload-form");
  if (upload) {
    var file = document.getElementById("upload-file");
    var button = document.getElementById("upload-button");
    var status = document.getElementById("upload-status");
    var progress = document.getElementById("upload-progress");
    var errorBox = document.getElementById("upload-error");
    var size = function (n) {
      var units = ["bytes", "KB", "MB", "GB"], i = 0;
      while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
      return (i > 1 && n < 10 ? n.toFixed(1) : Math.round(n)) + " " + units[i];
    };
    var showError = function (text) {
      errorBox.textContent = text;
      errorBox.hidden = false;
      progress.hidden = true;
      status.textContent = "";
      file.disabled = false;
      button.disabled = !file.files.length;
    };
    file.addEventListener("change", function () {
      errorBox.hidden = true;
      var f = file.files[0];
      button.disabled = !f;
      status.textContent = "";
      if (!f) return;
      var free = Number(upload.dataset.free), reserve = Number(upload.dataset.reserve);
      if (free && f.size > free - reserve) {
        showError("Not enough free space on the Kali box for " + size(f.size) + " (" + size(free) + " free).");
        button.disabled = true;
      } else {
        status.textContent = f.name + ", " + size(f.size);
      }
    });
    upload.addEventListener("submit", function (event) {
      event.preventDefault();
      var f = file.files[0];
      if (!f) return;
      errorBox.hidden = true;
      button.disabled = true;
      file.disabled = true;
      progress.hidden = false;
      progress.value = 0;
      var xhr = new XMLHttpRequest();
      xhr.open("POST", "/backups/upload?filename=" + encodeURIComponent(f.name));
      xhr.setRequestHeader("Content-Type", "application/zip");
      xhr.upload.addEventListener("progress", function (e) {
        if (!e.lengthComputable) return;
        progress.value = Math.round(100 * e.loaded / e.total);
        status.textContent = "Uploading… " + size(e.loaded) + " of " + size(e.total);
        if (e.loaded === e.total) status.textContent = "Checking every file…";
      });
      xhr.addEventListener("load", function () {
        var data = {};
        try { data = JSON.parse(xhr.responseText); } catch (e) {}
        if (xhr.status === 200 && data.redirect) { location.href = data.redirect; return; }
        showError(data.error || data.detail || ("The upload failed (HTTP " + xhr.status + ")."));
      });
      xhr.addEventListener("error", function () { showError("The upload failed: the connection to RunBook was lost. Nothing was kept."); });
      xhr.send(f);
    });
  }
})();
