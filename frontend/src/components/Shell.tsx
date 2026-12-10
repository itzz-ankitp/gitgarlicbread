import { useState, type ReactNode } from "react";
import { NavLink, useLocation, useNavigate } from "react-router-dom";
import { useAuth, type User } from "../auth";
import { Clock } from "./ui";
import { GuideStrip, Palette } from "./Guide";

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

/* Line icons (24px grid, 1.6 stroke) keyed by route. */
const ICON: Record<string, string> = {
  "/app/admin": "M4 13h6V4H4zM14 20h6v-9h-6zM4 20h6v-4H4zM14 7h6V4h-6z",
  "/app/admin/exams": "M7 3h8l4 4v14H7zM15 3v4h4M10 12h6M10 16h4",
  "/app/admin/centres": "M3 21h18M5 21V9l7-5 7 5v12M10 21v-6h4v6",
  "/app/admin/people": "M9 11a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM3 20c0-3.3 2.7-6 6-6s6 2.7 6 6M16 5.5a3 3 0 0 1 0 5.5M18 14c2 .8 3 3 3 6",
  "/app/audit": "M12 3l8 4v5c0 5-3.4 8-8 9-4.6-1-8-4-8-9V7zM9 12l2 2 4-4",
  "/app/sentinel": "M12 12m-2 0a2 2 0 1 0 4 0 2 2 0 1 0-4 0M7.8 7.8a6 6 0 0 0 0 8.4M16.2 16.2a6 6 0 0 0 0-8.4M5 5a10 10 0 0 0 0 14M19 19a10 10 0 0 0 0-14",
  "/app/sentinel/lab": "M9 3h6M10 3v6l-5 9a2 2 0 0 0 1.8 3h10.4a2 2 0 0 0 1.8-3l-5-9V3M7.5 15h9",
  "/app/sentinel/incidents": "M12 3l9 16H3zM12 10v4M12 17v.5",
  "/app/sentinel/custody": "M4 7l8-4 8 4v10l-8 4-8-4zM4 7l8 4 8-4M12 11v10",
  "/app/setter": "M4 20h4L19 9l-4-4L4 16zM13 7l4 4",
  "/app/reviewer": "M4 6h10M4 12h10M4 18h6M15 17l2 2 4-4",
  "/app/trustee": "M15 7a4 4 0 1 1-3.5 6L4 20.5V17h3v-3h3l1.5-1.5A4 4 0 0 1 15 7zM16 10.5v.01",
  "/app/trustee/history": "M12 8v4l3 2M3 12a9 9 0 1 0 3-6.7L3 8M3 3v5h5",
  "/app/centre": "M3 5h18v11H3zM8 20h8M12 16v4",
  "/app/investigator": "M10.5 17a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13zM15.5 15.5L21 21",
};
export const Icon = ({ to }: { to: string }) => (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d={ICON[to] ?? "M5 12h14"} />
  </svg>
);

const SEC_TABS = [
  { to: "/app/sentinel/rf", label: "RF Sentinel (SDR spectrum)" }, { to: "/app/sentinel/custody", label: "RFID paper custody" },
  { to: "/app/sentinel/transit", label: "Transit locks" }, { to: "/app/sentinel/devices", label: "Devices & network" },
  { to: "/app/sentinel/incidents", label: "Incidents & evidence" },
];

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
              <Icon to={it.to} />
              <span className="grow">{it.label}</span>
              <span className="idx">{String(i + 1).padStart(2, "0")}</span>
            </NavLink>
          ))}
        </nav>
        <div className="rail-foot">
          <div className="row" style={{ gap: 10, flexWrap: "nowrap" }}>
            <span className="avatar">{user.display_name.split(" ").map((w) => w[0]).slice(0, 2).join("")}</span>
            <div style={{ minWidth: 0 }}>
              <div className="who">{user.display_name}</div>
              <div className="muted mono" style={{ fontSize: 11 }}>{user.username} · {user.role}</div>
            </div>
          </div>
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
          <div className="row" style={{ gap: 14 }}>
            <button className="kbar" onClick={() => window.dispatchEvent(new Event("gp-palette"))} aria-label="Go to screen">
              Go to… <kbd>Ctrl K</kbd>
            </button>
            <span className="pulse" title="Connected to the Ghost Paper API" />
            <Clock />
          </div>
        </header>
        <main className="page">
          <GuideStrip />
          {children}
        </main>
        <Palette items={user.role === "ADMIN" ? [...items, ...SEC_TABS] : items} />
      </div>
    </div>
  );
}
