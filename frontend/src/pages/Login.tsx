import { useState, type FormEvent } from "react";
import { Link, Navigate, useNavigate } from "react-router-dom";
import { HOME, useAuth } from "../auth";
import { Mark } from "../components/Shell";

const DEMO = [
  ["admin", "Administrator", "Start here: control room, exams, RF sentinel, attack lab"],
  ["setter01", "Question setter", "Writes questions; never sees a paper"],
  ["reviewer1", "Reviewer", "Approves questions into the bank"],
  ["trustee3", "Release trustee", "Signs release with a private key (3 of 5)"],
  ["centre-c001", "Centre · online", "Unlocks the paper at time T"],
  ["centre-c005", "Centre · offline", "Unlocks via 148-byte SMS code"],
  ["investigator", "Investigator", "Traces a leaked photo to its centre"],
];

export default function Login() {
  const { user, login } = useAuth();
  const nav = useNavigate();
  const [username, setU] = useState("");
  const [password, setP] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  if (user) return <Navigate to={HOME[user.role]} replace />;

  async function quick(u: string) {
    setU(u);
    setP("ghostpaper-demo");
    setBusy(true);
    setErr(null);
    try {
      const r = await login(u, "ghostpaper-demo");
      nav(HOME[r.role]);
    } catch (ex) {
      setErr((ex as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!username || !password) {
      setErr("Enter a username and password.");
      return;
    }
    setBusy(true);
    setErr(null);
    try {
      const u = await login(username.trim(), password);
      nav(HOME[u.role]);
    } catch (ex) {
      setErr((ex as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth">
      <aside className="auth-side">
        <Link to="/" className="mark">
          <Mark />
          <b>Ghost Paper</b>
        </Link>
        <div>
          <div className="label">Restricted system</div>
          <h1 className="display" style={{ fontSize: 64, marginTop: 16 }}>
            Authenticated access only.
          </h1>
          <p className="dim" style={{ maxWidth: 460, marginTop: 18 }}>
            Every sign-in, approval, retrieval and investigation step is written to a hash-chained ledger with signed, independently timestamped
            checkpoints. Roles are enforced on the server. Private keys for trustees and centres never leave their devices.
          </p>
        </div>
        <div className="muted mono" style={{ fontSize: 11 }}>SESSION · HttpOnly · SameSite=Strict · CSRF-bound</div>
      </aside>
      <div className="auth-form">
        <form onSubmit={submit} noValidate>
          <h2 className="display" style={{ fontSize: 40 }}>Sign in</h2>
          <p className="muted" style={{ marginTop: 6 }}>Use your operator credentials.</p>
          <div className="stack" style={{ marginTop: 26 }}>
            <label className="field">
              <span>Username</span>
              <input autoComplete="username" value={username} onChange={(e) => setU(e.target.value)} aria-invalid={!!err && !username} autoFocus />
            </label>
            <label className="field">
              <span>Password</span>
              <input type="password" autoComplete="current-password" value={password} onChange={(e) => setP(e.target.value)} aria-invalid={!!err && !password} />
            </label>
            {err && <div className="alert bad" role="alert">{err}</div>}
            <button className="btn primary" style={{ width: "100%", height: 40 }} disabled={busy}>
              {busy ? "Verifying…" : "Sign in"}
            </button>
          </div>
          <hr />
          <div className="label" style={{ marginBottom: 10 }}>One-click demo sign-in · password “ghostpaper-demo”</div>
          <div className="demo-users">
            {DEMO.map(([u, r, d], i) => (
              <button type="button" key={u} className={i === 0 ? "hero" : ""} disabled={busy} onClick={() => quick(u)}>
                <small>{r}</small>
                {u}
                <em>{d}</em>
              </button>
            ))}
          </div>
        </form>
      </div>
    </div>
  );
}
