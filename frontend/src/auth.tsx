import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { api, setCsrf } from "./api";

export interface User {
  id: number;
  username: string;
  display_name: string;
  role: "ADMIN" | "SETTER" | "REVIEWER" | "TRUSTEE" | "CENTRE" | "INVESTIGATOR";
  centre_id: number | null;
  setter_code: string | null;
}

interface AuthCtx {
  user: User | null;
  loading: boolean;
  login: (u: string, p: string) => Promise<User>;
  logout: () => Promise<void>;
}

const Ctx = createContext<AuthCtx>(null as unknown as AuthCtx);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.post("/api/auth/session").then((r) => {
      setCsrf(r.csrf);
      setUser(r.user);
    }).catch(() => setUser(null)).finally(() => setLoading(false));
  }, []);

  // A 401/403 from a page usually means this tab's login was replaced (another tab signed in
  // as someone else) or expired. Re-check once and follow the real session.
  useEffect(() => {
    let busy = false;
    const onCheck = async () => {
      if (busy) return;
      busy = true;
      try {
        const r = await api.post("/api/auth/session");
        setCsrf(r.csrf);
        setUser((prev) => (prev && prev.id === r.user.id ? prev : r.user));
      } catch {
        setCsrf(null);
        setUser(null);
      } finally {
        setTimeout(() => (busy = false), 2000);
      }
    };
    window.addEventListener("gp:auth-check", onCheck);
    return () => window.removeEventListener("gp:auth-check", onCheck);
  }, []);

  const login = useCallback(async (username: string, password: string) => {
    const r = await api.post("/api/auth/login", { username, password });
    setCsrf(r.csrf);
    setUser(r.user);
    return r.user as User;
  }, []);

  const logout = useCallback(async () => {
    try {
      await api.post("/api/auth/logout");
    } finally {
      setCsrf(null);
      setUser(null);
    }
  }, []);

  return <Ctx.Provider value={{ user, loading, login, logout }}>{children}</Ctx.Provider>;
}

export const useAuth = () => useContext(Ctx);

export const HOME: Record<User["role"], string> = {
  ADMIN: "/app/admin",
  SETTER: "/app/setter",
  REVIEWER: "/app/reviewer",
  TRUSTEE: "/app/trustee",
  CENTRE: "/app/centre",
  INVESTIGATOR: "/app/investigator",
};
