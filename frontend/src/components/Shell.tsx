import { useState, type ReactNode } from "react";
import { NavLink, useLocation, useNavigate } from "react-router-dom";
import { useAuth, type User } from "../auth";
import { Clock } from "./ui";

export function Mark({ size = 26 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
      <path d="M9 6h11l5 5v15H9z" fill="none" stroke="#e9e5db" strokeWidth="1.5" />
      <path d="M20 6v5h5" fill="none" stroke="#e9e5db" strokeWidth="1.5" />
      <path d="M12 15h8M12 18h5" stroke="#5d5b55" strokeWidth="1.2" />
      <circle cx="18.5" cy="21" r="3.2" fill="#e0533d" />
    </svg>
  );
}

const NAV: Record<User["role"], { to: string; label: string }[]> = {
  ADMIN: [
    { to: "/app/admin", label: "Overview" },
    { to: "/app/admin/exams", label: "Examinations" },
    { to: "/app/admin/centres", label: "Centres" },
    { to: "/app/admin/people", label: "People & trustees" },
    { to: "/app/audit", label: "Audit ledger" },
    { to: "/app/sentinel", label: "Security operations" },
    { to: "/app/sentinel/lab", label: "Red / Blue lab" },
  ],
  SETTER: [{ to: "/app/setter", label: "My questions" }],
  REVIEWER: [{ to: "/app/reviewer", label: "Review queue" }],
  TRUSTEE: [{ to: "/app/trustee", label: "Release requests" }, { to: "/app/trustee/history", label: "My signatures" }],
  CENTRE: [{ to: "/app/centre", label: "Centre terminal" }],
  INVESTIGATOR: [{ to: "/app/investigator", label: "Investigations" }, { to: "/app/audit", label: "Audit ledger" },
    { to: "/app/sentinel/incidents", label: "Incidents & evidence" }, { to: "/app/sentinel/custody", label: "Page provenance" }],
};

const ROLE_NAME: Record<User["role"], string> = {
  ADMIN: "Examination control",
  SETTER: "Question setter",
  REVIEWER: "Reviewer",
  TRUSTEE: "Release trustee",
  CENTRE: "Examination centre",
  INVESTIGATOR: "Leak intelligence",
};

export function Shell({ children }: { children: ReactNode }) {
  const { user, logout } = useAuth();
  const nav = useNavigate();
  const loc = useLocation();
  const [open, setOpen] = useState(false);
  if (!user) return null;
  const items = NAV[user.role];
  const current = items.find((i) => loc.pathname === i.to) ?? items.filter((i) => loc.pathname.startsWith(i.to)).sort((a, b) => b.to.length - a.to.length)[0];
  return (
    <div className="shell">
      <aside className={`rail ${open ? "open" : ""}`} aria-label="Primary">
        <div className="rail-head">
          <a href="/" className="mark">
            <Mark />
            <b>Ghost Paper</b>
          </a>
          <div className="label" style={{ marginTop: 10 }}>{ROLE_NAME[user.role]}</div>
        </div>
        <nav>
          <span className="label">Workspace</span>
          {items.map((it, i) => (
            <NavLink key={it.to} to={it.to} end={it.to.split("/").length <= 3} className={({ isActive }) => `navlink ${isActive ? "active" : ""}`} onClick={() => setOpen(false)}>
              <span className="idx">{String(i + 1).padStart(2, "0")}</span>
              {it.label}
            </NavLink>
          ))}
        </nav>
        <div className="rail-foot">
          <div className="who">{user.display_name}</div>
          <div className="muted mono" style={{ fontSize: 11 }}>{user.username} · {user.role}</div>
          <button className="btn sm" style={{ marginTop: 10, width: "100%" }} onClick={async () => { await logout(); nav("/login"); }}>
            Sign out
          </button>
        </div>
      </aside>
      <div className="main">
        <header className="topbar">
          <div className="row">
            <button className="btn sm menu-btn" aria-label="Open navigation" aria-expanded={open} onClick={() => setOpen(!open)}>☰</button>
            <span className="crumbs">
              Ghost Paper / <b>{current?.label ?? ROLE_NAME[user.role]}</b>
            </span>
          </div>
          <Clock />
        </header>
        <main className="page">{children}</main>
      </div>
    </div>
  );
}
