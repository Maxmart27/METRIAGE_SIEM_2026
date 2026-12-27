/**
 * Mínimo de caracteres de una contraseña: espejo de
 * `services/soc_api/security.py::MIN_PASSWORD_LENGTH`. Acá sólo evita un POST que
 * daría 422; la validación que cuenta es la del servidor. Endurecerlo exige
 * cambiar los dos.
 */
export const MIN_PASSWORD_LENGTH = 4;

/**
 * Motivo por el que la contraseña no sirve, o `null` si está bien.
 *
 * @param next     la contraseña elegida
 * @param repeat   la repetición, si se pide
 * @param current  la actual, si el formulario la exige: el backend rechaza reusarla
 */
export function passwordProblem(
  next: string,
  repeat?: string,
  current?: string,
): string | null {
  if (next.length < MIN_PASSWORD_LENGTH) {
    return `la contraseña necesita al menos ${MIN_PASSWORD_LENGTH} caracteres`;
  }
  if (repeat !== undefined && next !== repeat) {
    return "las dos contraseñas no coinciden";
  }
  if (current !== undefined && current.length > 0 && next === current) {
    return "la contraseña nueva tiene que ser distinta de la actual";
  }
  return null;
}
