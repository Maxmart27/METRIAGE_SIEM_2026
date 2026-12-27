import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import {
  api,
  clearToken,
  getToken,
  isTokenExpired,
  replaceToken,
  setToken,
  tokenExpiry,
  UNAUTHORIZED_EVENT,
} from "@/api/client";
import type { LoginRequest, LoginResponse, Me, TokenRefresh } from "@/api/types";
import { clear as clearInvestigation } from "@/lib/investigation";

/** Últimos activos abiertos en el grafo (`IncidentGraph.tsx`). */
const GRAPH_RECENTS_KEY = "metriage.graph.recents";

export type HomeRoute = "/dashboard" | "/incidents" | "/audit";

interface AuthCtx {
  me: Me | null;
  token: string | null;
  loading: boolean;
  /** Ruta inicial según los permisos efectivos. */
  homeRoute: HomeRoute;
  /** Clave temporal del alta: hay que cambiarla antes de usar el sistema. */
  mustChangePassword: boolean;
  /** `otp`: el código de un solo uso, si la cuenta tiene MFA. */
  login: (username: string, password: string, remember: boolean, otp?: string) => Promise<void>;
  logout: () => void;
  /** Cambia la contraseña propia; devuelve el perfil ya desbloqueado. */
  changePassword: (current: string, next: string) => Promise<void>;
  /**
   * Adopta el token que el servidor emite al revocar los anteriores (cambio de
   * clave, alta del MFA) y relee el perfil.
   */
  adoptToken: (resp: TokenRefresh) => Promise<void>;
  can: (perm: string) => boolean;
}

const Ctx = createContext<AuthCtx | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [token, setTok] = useState<string | null>(() => {
    const t = getToken();
    // Un token vencido se descarta antes del primer render.
    if (t && isTokenExpired(t)) {
      clearToken();
      return null;
    }
    return t;
  });
  // Sin token se arranca en «listo, sin sesión»: el login aparece de inmediato y no
  // se pide un /auth/me que daría 401.
  const [loading, setLoading] = useState(() => getToken() !== null);
  const timer = useRef<number | undefined>(undefined);
  /** Token adoptado por `adoptToken`, que ya relee el perfil por su cuenta. */
  const adopted = useRef<string | null>(null);

  // Carga del perfil
  useEffect(() => {
    if (!token) {
      setMe(null);
      setLoading(false);
      return;
    }
    // `adoptToken` ya relee el perfil. Cargar acá pondría `loading` y desmontaría la
    // pantalla que pidió el cambio.
    if (adopted.current === token) return;
    let alive = true;
    setLoading(true);
    api
      .get<Me>("/auth/me")
      .then((m) => alive && setMe(m))
      .catch(() => alive && setMe(null))
      .finally(() => alive && setLoading(false));
    return () => {
      alive = false;
    };
  }, [token]);

  // Cierra la sesión al vencer el token.
  useEffect(() => {
    window.clearTimeout(timer.current);
    if (!token) return;
    const exp = tokenExpiry(token);
    if (exp === null) return;
    const ms = exp - Date.now();
    if (ms <= 0) {
      doLogout();
      return;
    }
    // `setTimeout` satura por encima de ~24,8 días; los TTL no llegan ahí.
    timer.current = window.setTimeout(() => doLogout(), ms);
    return () => window.clearTimeout(timer.current);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token]);

  // Un 401 de cualquier petición cierra la sesión.
  useEffect(() => {
    const onUnauthorized = () => {
      setTok(null);
      setMe(null);
      setLoading(false);
    };
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
  }, []);

  const login = useCallback(
    async (username: string, password: string, remember: boolean, otp?: string) => {
      const body: LoginRequest = { username, password, remember };
      if (otp) body.otp = otp;
      const resp = await api.post<LoginResponse>("/auth/login", body);
      setToken(resp.access_token, remember);
      setMe(resp.user);
      setTok(resp.access_token);
    },
    [],
  );

  function doLogout(): void {
    // El logout del servidor revoca todos los tokens de la cuenta (`token_version`).
    // `authHeaders` lee el token antes del primer `await`, así que sale con él
    // puesto. Si falla, la sesión se cierra igual en el cliente.
    api.post("/auth/logout").catch(() => undefined);
    clearToken();
    clearInvestigation();
    // Los últimos activos vistos son datos de la investigación: no quedan para la
    // próxima persona que use este equipo.
    try {
      localStorage.removeItem(GRAPH_RECENTS_KEY);
    } catch {
      /* almacenamiento bloqueado: no hay nada que borrar */
    }
    setTok(null);
    setMe(null);
    setLoading(false);
  }

  const logout = useCallback(doLogout, []);

  const adoptToken = useCallback(async (resp: TokenRefresh) => {
    adopted.current = resp.access_token;
    replaceToken(resp.access_token);
    setTok(resp.access_token);
    setMe(await api.get<Me>("/auth/me"));
  }, []);

  const changePassword = useCallback(
    async (current: string, next: string) => {
      // Cambiar la clave revoca las demás sesiones; el servidor devuelve un token nuevo.
      const resp = await api.post<TokenRefresh>("/auth/change-password", {
        current_password: current,
        new_password: next,
      });
      await adoptToken(resp);
    },
    [adoptToken],
  );

  const can = useCallback(
    (perm: string) => !!me && (me.is_superuser || me.permissions.includes(perm)),
    [me],
  );

  // Los líderes aterrizan en el Dashboard y el analista en Incidentes. Quien sólo
  // audita no tiene bandeja: va a la auditoría.
  const homeRoute: HomeRoute = can("dashboard:read")
    ? "/dashboard"
    : !can("alerts:read") && can("audit:read")
      ? "/audit"
      : "/incidents";
  const mustChangePassword = !!me?.must_change_password;

  const value = useMemo(
    () => ({
      me,
      token,
      loading,
      homeRoute,
      mustChangePassword,
      login,
      logout,
      changePassword,
      adoptToken,
      can,
    }),
    [
      me,
      token,
      loading,
      homeRoute,
      mustChangePassword,
      login,
      logout,
      changePassword,
      adoptToken,
      can,
    ],
  );

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAuth(): AuthCtx {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error("useAuth debe usarse dentro de <AuthProvider>");
  return ctx;
}
