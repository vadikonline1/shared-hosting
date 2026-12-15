// Shows only the fields that belong to the selected site type.
document.addEventListener("DOMContentLoaded", () => {
  const kind = document.querySelector("select[name=kind]");
  if (!kind) return;
  const sync = () => {
    document.querySelectorAll("[data-kinds]").forEach((el) => {
      el.hidden = !el.dataset.kinds.split(" ").includes(kind.value);
    });
  };
  kind.addEventListener("change", sync);
  sync();
});
