import { useState, type FormEvent } from "react";
import { api, fmtTime } from "../../api";
import { Badge, Dialog, ErrorBox, Hash, Loading, PageHead, Panel, useAction, useApi } from "../../components/ui";

export default function People() {
  const [role, setRole] = useState("");
  const users = useApi(() => api.get<any[]>(`/api/admin/users${role ? `?role=${role}` : ""}`), [role]);
  const trustees = useApi(() => api.get<any[]>("/api/admin/trustees"), []);
  const { busy, run } = useAction();
  const [open, setOpen] = useState(false);
  return (
    <>
      <PageHead title="People & trustees" sub="Role assignment is enforced server-side. Trustees and centres are enrolled through key ceremonies, not by creating accounts." actions={<button className="btn primary" onClick={() => setOpen(true)}>Add user</button>} />
      <div className="grid">
        <div className="c12">
          <Panel title="Release trustees · 3 of 5 required" flush>
            {trustees.loading ? <Loading /> : trustees.error ? <ErrorBox error={trustees.error} /> : (
              <table className="data">
                <thead><tr><th>Slot</th><th>Trustee</th><th>Status</th><th>Signing key (Ed25519)</th><th>Share key (X25519)</th><th /></tr></thead>
                <tbody>
                  {trustees.data!.map((t) => (
                    <tr key={t.id}>
                      <td className="mono">T{t.slot}</td><td>{t.name}<div className="muted mono" style={{ fontSize: 11 }}>{t.username}</div></td>
                      <td><Badge v={t.status} /></td><td><Hash v={t.ed25519_pk} n={10} /></td><td><Hash v={t.x25519_pk} n={10} /></td>
                      <td><button className="btn sm" disabled={t.status !== "ACTIVE" || !!busy} onClick={() => confirm(`Revoke trustee T${t.slot}? Their approvals will no longer count.`) && run("r", () => api.post(`/api/admin/trustees/${t.id}/revoke`), "Trustee revoked").then(() => trustees.reload())}>Revoke</button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Panel>
        </div>
        <div className="c12">
          <Panel title="Accounts" actions={
            <select aria-label="Filter by role" value={role} onChange={(e) => setRole(e.target.value)} style={{ width: 180 }}>
              <option value="">All (except centres)</option>
              {["ADMIN", "SETTER", "REVIEWER", "TRUSTEE", "INVESTIGATOR", "CENTRE"].map((r) => <option key={r}>{r}</option>)}
            </select>
          } flush>
            {users.loading ? <Loading /> : users.error ? <ErrorBox error={users.error} /> : (
              <div className="table-wrap">
                <table className="data">
                  <thead><tr><th>Username</th><th>Name</th><th>Role</th><th>Setter code</th><th>Created</th><th>Status</th><th /></tr></thead>
                  <tbody>
                    {users.data!.map((u) => (
                      <tr key={u.id}>
                        <td className="mono">{u.username}</td><td>{u.display_name}</td><td><Badge tone="info" v={u.role} /></td>
                        <td className="mono">{u.setter_code ?? "-"}</td><td className="muted" style={{ fontSize: 12 }}>{fmtTime(u.created_at)}</td>
                        <td>{u.active ? <Badge v="ACTIVE" /> : <Badge v="REVOKED">disabled</Badge>}</td>
                        <td><button className="btn sm" disabled={!!busy} onClick={() => run("a", () => api.post(`/api/admin/users/${u.id}/active`, { active: !u.active }), "Account updated").then(() => users.reload())}>{u.active ? "Disable" : "Enable"}</button></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </div>
      </div>
      {open && <AddUser onClose={() => setOpen(false)} onDone={() => { setOpen(false); users.reload(); }} />}
    </>
  );
}

function AddUser({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [f, setF] = useState({ username: "", display_name: "", role: "REVIEWER", password: "" });
  const [err, setErr] = useState<string | null>(null);
  const { busy, run } = useAction();
  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!/^[a-z0-9_.-]{3,64}$/.test(f.username)) return setErr("Username: 3–64 lowercase letters, digits, . _ -");
    if (f.password.length < 12) return setErr("Password must be at least 12 characters.");
    setErr(null);
    const r = await run("add", () => api.post("/api/admin/users", f), "User created");
    if (r) onDone();
  }
  return (
    <Dialog title="Add user" onClose={onClose} footer={<><button className="btn ghost" onClick={onClose}>Cancel</button><button className="btn primary" form="user-form" disabled={!!busy}>Create</button></>}>
      <form id="user-form" className="stack" onSubmit={submit}>
        <label className="field"><span>Username</span><input value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} /></label>
        <label className="field"><span>Display name</span><input value={f.display_name} onChange={(e) => setF({ ...f, display_name: e.target.value })} /></label>
        <label className="field"><span>Role</span>
          <select value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}>{["ADMIN", "SETTER", "REVIEWER", "INVESTIGATOR"].map((r) => <option key={r}>{r}</option>)}</select>
        </label>
        <label className="field"><span>Initial password</span><input type="password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} /></label>
        {err && <div className="alert bad">{err}</div>}
      </form>
    </Dialog>
  );
}
