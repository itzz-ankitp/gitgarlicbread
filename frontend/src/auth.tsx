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
    api.get("/api/auth/me").then((r) => {
      setCsrf(r.csrf);
      setUser(r.user);
    }).catch(() => setUser(null)).finally(() => setLoading(false));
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
