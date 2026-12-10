import type { ReactNode } from "react";
import { NavLink } from "react-router-dom";
import { Badge } from "../../components/ui";
import { useLiveStatus } from "./live";

export const fmtHz = (h?: number | null) => (h == null ? "-" : h >= 1e9 ? `${(h / 1e9).toFixed(4)} GHz` : h >= 1e6 ? `${(h / 1e6).toFixed(3)} MHz` : `${(h / 1e3).toFixed(1)} kHz`);

/** Simulated data must never look like physical evidence. */
export function ModeBadge({ mode }: { mode?: string }) {
  if (mode === "PHYSICAL") return <Badge tone="ok">PHYSICAL</Badge>;
  if (mode === "HARDWARE_IN_LOOP") return <Badge tone="info">HARDWARE-IN-LOOP</Badge>;
  if (mode === "APPLICATION") return <Badge tone="info">APPLICATION AUDIT</Badge>;
  return <Badge tone="warn">SIMULATED · not evidence</Badge>;
}

const SEV: Record<string, string> = { CRITICAL: "bad", HIGH: "bad", MEDIUM: "warn", LOW: "", INFO: "" };
export const SevBadge = ({ v }: { v: string }) => <Badge tone={SEV[v] ?? ""}>{v}</Badge>;
const CTL: Record<string, string> = { PREVENTED: "ok", DETECTED: "warn", INVESTIGATIVE: "info" };
export const CtlBadge = ({ v }: { v: string }) => <Badge tone={CTL[v] ?? ""}>{v}</Badge>;

export function StatusBadge({ v }: { v: string }) {
  const tone = v.startsWith("ACCEPTED_FLAGGED") ? "warn" : v.startsWith("ACCEPTED") ? "ok" : v === "DUPLICATE_SUPPRESSED" ? "" : "bad";
  return <Badge tone={tone}>{v.replace(/_/g, " ")}</Badge>;
}

const TABS = [
  ["/app/sentinel", "Overview"], ["/app/sentinel/rf", "RF Sentinel"], ["/app/sentinel/custody", "RFID custody"],
  ["/app/sentinel/transit", "Transit locks"], ["/app/sentinel/devices", "Devices & network"], ["/app/sentinel/lab", "Red / Blue lab"],
  ["/app/sentinel/incidents", "Incidents & evidence"],
];

export function SubNav({ admin = true }: { admin?: boolean }) {
  const live = useLiveStatus();
  const tabs = admin ? TABS : TABS.filter(([p]) => ["/app/sentinel/custody", "/app/sentinel/incidents"].includes(p));
  return (
    <div className="row between" style={{ marginBottom: 18, flexWrap: "wrap", gap: 8 }}>
      <div className="tabs" role="tablist">
        {tabs.map(([to, l]) => (
          <NavLink key={to} to={to} end className={({ isActive }) => (isActive ? "on" : "")}>{l}</NavLink>
        ))}
      </div>
      <span className="muted mono" style={{ fontSize: 11 }} title="Server-Sent Events link to the API">
        ● live updates: <b className={live === "live" ? "ok" : "warn"}>{live}</b>
      </span>
    </div>
  );
}

export function Note({ children }: { children: ReactNode }) {
  return <p className="muted" style={{ fontSize: 12, marginTop: 8 }}>{children}</p>;
}

export const ago = (t?: number | null) => (t ? new Date(t * 1000).toLocaleTimeString() : "-");
