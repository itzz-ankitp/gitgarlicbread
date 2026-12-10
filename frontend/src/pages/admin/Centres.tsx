import { useState } from "react";
import { api, fmtTime } from "../../api";
import { Badge, Dialog, Empty, ErrorBox, Hash, Loading, PageHead, Panel, useAction, useApi } from "../../components/ui";

export default function Centres() {
  const [q, setQ] = useState("");
  const [status, setStatus] = useState("");
  const [conn, setConn] = useState("");
  const [page, setPage] = useState(1);
  const { data, error, loading, reload } = useApi(() => api.get(`/api/admin/centres?q=${encodeURIComponent(q)}&status=${status}&connectivity=${conn}&page=${page}&size=50`), [q, status, conn, page]);
  const [sel, setSel] = useState<any>(null);
  const [enroll, setEnroll] = useState<any>(null);
  const { busy, run } = useAction();
  const pages = data ? Math.max(1, Math.ceil(data.total / 50)) : 1;
  return (
    <>
      <PageHead title="Examination centres" sub="Unique device credentials (Ed25519 for authentication, X25519 for package decryption). Revoking a credential prevents its release key from ever being issued." />
      <div className="toolbar">
        <input type="search" placeholder="Search code, name, region" aria-label="Search centres" value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} />
        <select aria-label="Status filter" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}>
          <option value="">All statuses</option><option>ACTIVE</option><option>REVOKED</option>
        </select>
        <select aria-label="Connectivity filter" value={conn} onChange={(e) => { setConn(e.target.value); setPage(1); }}>
          <option value="">All connectivity</option><option>ONLINE</option><option>OFFLINE</option>
        </select>
        <span className="grow" />
        <span className="muted num" style={{ fontSize: 12 }}>{data?.total ?? 0} centres</span>
      </div>
      {error && <ErrorBox error={error} retry={reload} />}
      <Panel flush>
        {loading && !data ? <Loading /> : !data?.items.length ? <Empty title="No centres match" /> : (
          <div className="table-wrap">
            <table className="data">
              <thead><tr><th>Code</th><th>Name</th><th>Region</th><th>Status</th><th>Link</th><th>Device key</th><th>Last seen</th></tr></thead>
              <tbody>
                {data.items.map((c: any) => (
                  <tr key={c.id} className="click" tabIndex={0} onClick={() => setSel(c)} onKeyDown={(k) => k.key === "Enter" && setSel(c)}>
                    <td className="mono">{c.code}</td><td>{c.name}</td><td className="dim">{c.region}</td>
                    <td><Badge v={c.status} /></td><td><Badge v={c.connectivity} /></td>
                    <td><Hash v={c.ed25519_pk} n={8} /></td>
                    <td className="muted" style={{ fontSize: 12 }}>{fmtTime(c.last_seen_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      <div className="row" style={{ marginTop: 14, justifyContent: "flex-end" }}>
        <button className="btn sm" disabled={page <= 1} onClick={() => setPage(page - 1)}>← Prev</button>
        <span className="num muted" style={{ fontSize: 12 }}>{page} / {pages}</span>
        <button className="btn sm" disabled={page >= pages} onClick={() => setPage(page + 1)}>Next →</button>
      </div>
      {sel && (
        <Dialog title={`${sel.code} · ${sel.name}`} onClose={() => setSel(null)} footer={
          <>
            <button className="btn" disabled={!!busy} onClick={() => run("conn", () => api.post(`/api/admin/centres/${sel.id}/connectivity`, { connectivity: sel.connectivity === "ONLINE" ? "OFFLINE" : "ONLINE" }), "Connectivity updated").then(() => { setSel(null); reload(); })}>
              Mark {sel.connectivity === "ONLINE" ? "offline" : "online"}
            </button>
            <button className="btn" disabled={!!busy} onClick={() => run("enr", () => api.post(`/api/admin/centres/${sel.id}/enrollment`)).then((r) => r && setEnroll(r))}>Issue enrolment code</button>
            <button className="btn seal" disabled={!!busy || sel.status === "REVOKED"} onClick={() => { if (confirm(`Revoke ${sel.code}? Its release key will never be issued and its operator accounts are disabled.`)) run("rev", () => api.post(`/api/admin/centres/${sel.id}/revoke`), "Credential revoked").then(() => { setSel(null); reload(); }); }}>
              Revoke credential
            </button>
          </>
        }>
          <dl className="kv">
            <dt>Status</dt><dd><Badge v={sel.status} /></dd>
            <dt>Connectivity</dt><dd><Badge v={sel.connectivity} /></dd>
            <dt>Ed25519 (auth)</dt><dd><Hash v={sel.ed25519_pk} full /></dd>
            <dt>X25519 (decrypt)</dt><dd><Hash v={sel.x25519_pk} full /></dd>
            <dt>Issued</dt><dd>{fmtTime(sel.credential_issued_at)}</dd>
            <dt>Revoked</dt><dd>{fmtTime(sel.revoked_at)}</dd>
          </dl>
          {enroll && (
            <div className="alert warn" style={{ marginTop: 16 }}>
              <div className="label">One-time enrolment code</div>
              <div className="mono" style={{ fontSize: 22, margin: "6px 0" }}>{enroll.enrollment_code}</div>
              <div style={{ fontSize: 12.5 }}>{enroll.note}</div>
            </div>
          )}
        </Dialog>
      )}
    </>
  );
}
