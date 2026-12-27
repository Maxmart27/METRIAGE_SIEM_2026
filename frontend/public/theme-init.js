// Aplica el último tema usado antes de que React monte, para que recargar en
// claro no parpadee en oscuro. Lee la clave que mantiene `src/lib/theme.ts`.
try {
  var t = localStorage.getItem("metriage.theme.last");
  if (t === "light" || t === "dark") document.documentElement.dataset.theme = t;
} catch (e) {
  /* almacenamiento bloqueado: queda el tema oscuro */
}
