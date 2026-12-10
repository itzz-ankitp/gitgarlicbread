import { api, fmtTime } from "../../api";
import { Badge, Empty, ErrorBox, Hash, Loading, PageHead, Panel, useApi } from "../../components/ui";

export default function History() {
  const { data, error, loading, reload } = useApi(() => api.get("/api/trustee/history"), []);
  return (
    <>
      <PageHead title="My signatures" sub="Every decision you have signed, with the exact statement and signature retained on the ledger." />
      {error && <ErrorBox error={error} retry={reload} />}
      {loading && !data ? <Loading /> : (
        <>
          <Panel title="Your registered credential">
            <dl className="kv">
              <dt>Slot</dt><dd className="mono">T{data.slot}</dd>
              <dt>Ed25519</dt><dd><Hash v={data.ed25519_pk} full /></dd>
              <dt>X25519</dt><dd><Hash v={data.x25519_pk} full /></dd>
            </dl>
          </Panel>
          <div style={{ height: 20 }} />
          <Panel flush>
            {!data.items.length ? <Empty title="No signatures yet" /> : (
              <table className="data">
                <thead><tr><th>Exam</th><th>Request</th><th>Decision</th><th>Signed at</th><th>Manifest root</th><th>Signature</th></tr></thead>
                <tbody>
                  {data.items.map((a: any, i: number) => (
                    <tr key={i}>
                      <td className="mono">{a.exam_code}</td><td className="num">#{a.request_id}</td><td><Badge v={a.decision} /></td>
                      <td className="muted" style={{ fontSize: 12 }}>{fmtTime(a.at)}</td><td><Hash v={a.message.manifest_root} n={8} /></td><td><Hash v={a.signature} n={10} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Panel>
        </>
      )}
    </>
  );
}
