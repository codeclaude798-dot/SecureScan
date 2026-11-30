import React from 'react';
import { createRoot } from 'react-dom/client';
import './style.css';

type Finding = { check: string; severity: string; evidence: string; recommendation: string };
type ScanResult = {
  id: string; target: string; status_code: number; findings_count: number;
  findings: Finding[]; scanned_at: string; redirect_location?: string | null;
  resolved_addresses?: string[]; tls?: {
    subject?: string; issuer?: string; not_before?: string; not_after?: string;
    subject_alt_names?: string[]; tls_version?: string; cipher?: string; verified?: boolean;
  } | null; note: string;
};
type HistoryItem = { id: string; target: string; scanned_at: string; status_code: number; findings_count: number };
const API = 'http://127.0.0.1:8000';

function App() {
  const [url, setUrl] = React.useState('');
  const [authorized, setAuthorized] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [result, setResult] = React.useState<ScanResult | null>(null);
  const [history, setHistory] = React.useState<HistoryItem[]>([]);
  const [error, setError] = React.useState('');
  const [historyBusy, setHistoryBusy] = React.useState(false);

  async function loadHistory() {
    setHistoryBusy(true);
    try {
      const response = await fetch(API + '/api/v1/scans?limit=30');
      if (!response.ok) throw new Error('Could not load scan history');
      const data = await response.json();
      setHistory(data.items || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Local API is unavailable');
    } finally { setHistoryBusy(false); }
  }

  React.useEffect(() => { void loadHistory(); }, []);

  async function scan(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setError(''); setResult(null);
    try {
      const response = await fetch(API + '/api/v1/scan/url', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url, authorized })
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || 'Scan failed');
      setResult(data);
      await loadHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to connect to the local API');
    } finally { setBusy(false); }
  }

  async function openHistory(id: string) {
    setError('');
    try {
      const response = await fetch(API + '/api/v1/scans/' + encodeURIComponent(id));
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || 'Could not open scan');
      setResult(data);
    } catch (err) { setError(err instanceof Error ? err.message : 'Could not open scan'); }
  }

  return <main>
    <header>
      <div className="mark">S</div><div><b>SecureScan</b><small>DEFENSIVE WEB ASSESSMENT</small></div>
      <span className="local"><i /> LOCAL MODE</span>
    </header>

    <section className="hero">
      <p className="eyebrow">OPEN-SOURCE · LOCAL-FIRST · PASSIVE</p>
      <h1>Know your exposure.<br/><em>Fix it before it matters.</em></h1>
      <p className="sub">A conservative security configuration review for websites you own or are explicitly authorized to assess. Scan data is stored locally on this machine.</p>
    </section>

    <section className="panel">
      <div className="panelhead"><div><small>ASSESSMENT MODULE 01</small><h2>Website configuration review</h2></div><span className="tag">PASSIVE SCAN</span></div>
      <form onSubmit={scan}>
        <label htmlFor="url">TARGET URL</label>
        <input id="url" type="url" required placeholder="https://your-domain.com" value={url} onChange={e=>setUrl(e.target.value)} />
        <label className="confirm"><input type="checkbox" checked={authorized} onChange={e=>setAuthorized(e.target.checked)} /> I own this target or have explicit permission to assess it.</label>
        <button disabled={!authorized || busy}>{busy ? 'Assessing target…' : 'Run security review'} <span>↗</span></button>
      </form>
      <p className="hint">Safety: public IP destinations only · redirects not followed · response body not downloaded · TLS verification enabled.</p>
      {error && <p className="error" role="alert">{error}</p>}
    </section>

    {result && <section className="results">
      <div className="panelhead"><div><small>ASSESSMENT RESULTS</small><h2 className="target">{result.target}</h2><p className="muted">{new Date(result.scanned_at).toLocaleString()} · {result.resolved_addresses?.join(', ')}</p></div><span className="tag">HTTP {result.status_code}</span></div>
      <div className="stats">
        <div><strong>{result.findings_count}</strong><small>OBSERVATIONS</small></div>
        <div><strong>{result.findings.filter(f=>f.severity==='High'||f.severity==='Critical').length}</strong><small>HIGH PRIORITY</small></div>
        <div><strong>{result.tls?.verified ? 'Verified' : '—'}</strong><small>TLS VALIDATION</small></div>
      </div>
      {result.redirect_location && <p className="hint">Redirect observed (not followed): {result.redirect_location}</p>}
      {result.tls && <div className="tls"><b>TLS certificate and connection</b><p>Protocol: {result.tls.tls_version || '—'} · Cipher: {result.tls.cipher || '—'}</p><p>Subject: {result.tls.subject || '—'}</p><p>Issuer: {result.tls.issuer || '—'}</p><p>Valid until: {result.tls.not_after || '—'}</p>{result.tls.subject_alt_names?.length ? <p>DNS names: {result.tls.subject_alt_names.join(', ')}</p> : null}</div>}
      <h3>Findings</h3>
      {result.findings.length === 0 ? <p className="good">No missing headers or configuration observations were identified by these checks.</p> : result.findings.map((f,i)=><article key={i}><span className={'severity '+f.severity.toLowerCase()}>{f.severity}</span><div><b>{f.check}</b><p>{f.evidence}</p><small>{f.recommendation}</small></div></article>)}
      <p className="muted">{result.note}</p>
      <a className="download" href={API + '/api/v1/scans/' + encodeURIComponent(result.id) + '/report'}>Download JSON report ↗</a>
    </section>}

    <section className="history">
      <div className="panelhead"><div><small>LOCAL DATABASE</small><h2>Recent assessments</h2></div><button className="refresh" onClick={()=>void loadHistory()} disabled={historyBusy}>{historyBusy ? 'Loading…' : 'Refresh'}</button></div>
      {history.length === 0 ? <p className="muted">No saved scans yet. Your completed assessments will appear here.</p> : history.map(item=><button className="historyitem" key={item.id} onClick={()=>void openHistory(item.id)}><span><b>{item.target}</b><small>{new Date(item.scanned_at).toLocaleString()}</small></span><span className="historymeta">HTTP {item.status_code} · {item.findings_count} findings ↗</span></button>)}
    </section>
    <footer>SecureScan 0.2.0 · Local alpha · No cloud account or paid API required. Only the selected target receives a network request.</footer>
  </main>;
}

createRoot(document.getElementById('root')!).render(<App />);
