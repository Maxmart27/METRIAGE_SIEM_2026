// Cliente HTTP de la SOC API. Base: `/api` (proxy de Vite o de nginx) o
// VITE_SOC_API_URL. La única identidad es el JWT de `POST /auth/login` en
// `Authorization: Bearer`; la cabecera `X-User` del backend no se usa.

const BASE = (import.meta.env.VITE_SOC_API_URL as string | undefined) ?? "/api";

const TOKEN_KEY = "metriage.token";

/** Se emite ante cualquier 401: `AuthProvider` lo escucha y manda a /login. */
export const UNAUTHORIZED_EVENT = "metriage:unauthorized";

// Token: «Recordarme» decide el almacén. localStorage sobrevive al cierre del
// navegador; sessionStorage muere con la pestaña. Se lee de los dos.

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY) ?? sessionStorage.getItem(TOKEN_KEY);
}

export function setToken(token: string, remember: boolean): void {
  clearToken();
  (remember ? localStorage : sessionStorage).setItem(TOKEN_KEY, token);
}

export function clearToken(): void {
  localStorage.removeItem(TOKEN_KEY);
  sessionStorage.removeItem(TOKEN_KEY);
}

/**
 * Reemplaza el token por el que devuelve el servidor al cambiar la clave o activar
 * el MFA, que revocan los anteriores. Conserva el almacén elegido con «Recordarme».
 */
export function replaceToken(token: string): void {
  setToken(token, localStorage.getItem(TOKEN_KEY) !== null);
}

/**
 * Vencimiento del JWT en milisegundos epoch, o `null` si no se puede leer. No
 * verifica la firma: sirve para no mostrar una sesión vencida; valida el servidor.
 */
export function tokenExpiry(token: string): number | null {
  try {
    const payload = token.split(".")[1];
    if (!payload) return null;
    const json = atob(payload.replace(/-/g, "+").replace(/_/g, "/"));
    const exp = JSON.parse(json)?.exp;
    return typeof exp === "number" ? exp * 1000 : null;
  } catch {
    return null;
  }
}

export function isTokenExpired(token: string): boolean {
  const exp = tokenExpiry(token);
  return exp !== null && exp <= Date.now();
}

function authHeaders(): Record<string, string> {
  const token = getToken();
  return token ? { Authorization: `Bearer ${token}` } : {};
}

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

async function handle(resp: Response): Promise<Response> {
  if (resp.ok) return resp;

  let detail = resp.statusText;
  try {
    detail = (await resp.clone().json()).detail ?? detail;
  } catch {
    /* respuesta sin cuerpo JSON */
  }

  // 401: el token venció o no vale. Se descarta y se avisa a la app para que
  // navegue a /login sin recargar, conservando el destino.
  if (resp.status === 401) {
    clearToken();
    window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
  }
  throw new ApiError(resp.status, detail);
}

async function request<T>(path: string, opts: RequestInit = {}): Promise<T> {
  const resp = await handle(
    await fetch(`${BASE}${path}`, {
      ...opts,
      headers: {
        "Content-Type": "application/json",
        ...authHeaders(),
        ...(opts.headers ?? {}),
      },
    }),
  );
  if (resp.status === 204) return undefined as T;
  return (await resp.json()) as T;
}

export const api = {
  get: <T>(p: string) => request<T>(p),
  post: <T>(p: string, body?: unknown) =>
    request<T>(p, { method: "POST", body: body ? JSON.stringify(body) : undefined }),
  patch: <T>(p: string, body?: unknown) =>
    request<T>(p, { method: "PATCH", body: body ? JSON.stringify(body) : undefined }),
  put: <T>(p: string, body?: unknown) =>
    request<T>(p, { method: "PUT", body: body ? JSON.stringify(body) : undefined }),
  del: <T>(p: string) => request<T>(p, { method: "DELETE" }),

  /** Descarga por fetch y blob: un `<a href>` no puede llevar `Authorization`. */
  download: async (path: string, filename: string): Promise<void> => {
    const resp = await handle(await fetch(`${BASE}${path}`, { headers: authHeaders() }));
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
};
