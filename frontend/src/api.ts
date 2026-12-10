/** Backend client. Session lives in an HttpOnly SameSite=Strict cookie; the
 * CSRF token is held in memory only and sent on every state-changing call. */
let csrf: string | null = null;
export const setCsrf = (t: string | null) => {
  csrf = t;
};

export class ApiError extends Error {
  constructor(public status: number, message: string, public code?: string) {
    super(message);
  }
}

async function request<T>(method: string, path: string, body?: unknown, isForm = false): Promise<T> {
  const headers: Record<string, string> = { "X-GP-Client": "web" };
  if (method !== "GET" && csrf) headers["X-CSRF-Token"] = csrf;
  let payload: BodyInit | undefined;
  if (body !== undefined) {
    if (isForm) payload = body as FormData;
    else {
      headers["Content-Type"] = "application/json";
      payload = JSON.stringify(body);
    }
  }
  let res: Response;
  try {
    res = await fetch(path, { method, headers, body: payload, credentials: "same-origin" });
  } catch {
    throw new ApiError(0, "Network unavailable - the server cannot be reached.", "OFFLINE");
  }
  const ct = res.headers.get("content-type") ?? "";
  const data = ct.includes("application/json") ? await res.json() : await res.text();
  if (!res.ok && (res.status === 401 || res.status === 403) && !path.startsWith("/api/auth/")) {
    // The session may have been replaced by a login as another user in another tab.
    window.dispatchEvent(new CustomEvent("gp:auth-check"));
  }
  if (!res.ok) {
    let msg = typeof data === "string" ? data : data?.detail;
    if (Array.isArray(msg)) msg = msg.map((d: any) => `${(d.loc ?? []).slice(-1)[0] ?? ""}: ${d.msg}`).join("; ");
    throw new ApiError(res.status, msg || `HTTP ${res.status}`, typeof data === "object" ? data?.code : undefined);
  }
  return data as T;
}

export const api = {
  get: <T = any>(p: string) => request<T>("GET", p),
  post: <T = any>(p: string, b?: unknown) => request<T>("POST", p, b ?? {}),
  put: <T = any>(p: string, b?: unknown) => request<T>("PUT", p, b),
  form: <T = any>(p: string, f: FormData) => request<T>("POST", p, f, true),
};

export const fmtTime = (t?: number | null) => (t ? new Date(t * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" }) : "-");
export const fmtShort = (t?: number | null) => (t ? new Date(t * 1000).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" }) : "-");

export function relTime(t: number, now = Date.now() / 1000): string {
  const d = Math.round(t - now);
  const a = Math.abs(d);
  const unit = a < 60 ? `${a}s` : a < 3600 ? `${Math.floor(a / 60)}m ${a % 60}s` : a < 86400 ? `${Math.floor(a / 3600)}h ${Math.floor((a % 3600) / 60)}m` : `${Math.floor(a / 86400)}d`;
  return d >= 0 ? `in ${unit}` : `${unit} ago`;
}
