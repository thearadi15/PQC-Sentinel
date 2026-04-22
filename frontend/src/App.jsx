import React, { useState, useEffect } from 'react';
import axios from 'axios';
import { 
  ShieldAlert, 
  ShieldCheck, 
  Search, 
  RefreshCw, 
  ExternalLink,
  Lock,
  Zap,
  CheckCircle2,
  AlertTriangle
} from 'lucide-react';
import './App.css';

const API_BASE = 'http://localhost:8000';

function App() {
  const [target, setTarget] = useState('');
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(false);
  const [activeScan, setActiveScan] = useState(null);

  useEffect(() => {
    fetchScans();
    const interval = setInterval(fetchScans, 5000);
    return () => clearInterval(interval);
  }, []);

  const fetchScans = async () => {
    try {
      const resp = await axios.get(`${API_BASE}/scans`);
      setScans(resp.data);
    } catch (err) {
      console.error("Failed to fetch scans", err);
    }
  };

  const startScan = async () => {
    if (!target) return;
    setLoading(true);
    try {
      await axios.post(`${API_BASE}/scan`, { target });
      setTarget('');
    } catch (err) {
      alert("Scan failed to initiate");
    } finally {
      setLoading(false);
    }
  };

  const statusBadge = (label) => {
    const cls = label.includes('CRITICAL') ? 'badge-critical' :
                label.includes('WARNING') ? 'badge-warning' :
                label.includes('COMPLIANT') ? 'badge-compliant' : 'badge-certified';
    return <span className={`badge ${cls}`}>{label}</span>;
  };

  const getLatestScan = () => {
    return scans.length > 0 ? scans[scans.length - 1] : null;
  };

  const current = activeScan || getLatestScan();

  return (
    <div className="dashboard">
      <header>
        <div>
          <h1>PQC Scanner</h1>
          <p style={{ color: 'var(--text-muted)', margin: '0.5rem 0' }}>
            Quantum-Proof Cryptographic Bill of Materials Generator
          </p>
        </div>
        <div className="scan-controls">
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
            <div style={{ display: 'flex', gap: '1rem' }}>
              <input 
                placeholder="Enter target domain or IP (e.g., google.com)"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
              />
              <button onClick={startScan} disabled={loading}>
                {loading ? <RefreshCw className="animate-spin" /> : 'Run PQC Scan'}
              </button>
            </div>
            {scans.length > 0 && (
              <select 
                onChange={(e) => setActiveScan(scans.find(s => s.scan_id === e.target.value))}
                value={current?.scan_id}
                style={{ 
                  background: 'var(--bg-card)', 
                  color: 'white', 
                  border: '1px solid rgba(255,255,255,0.1)',
                  padding: '0.5rem',
                  borderRadius: '0.5rem'
                }}
              >
                {scans.slice().reverse().map(s => (
                  <option key={s.scan_id} value={s.scan_id}>
                    {s.target} - {s.scan_id} ({new Date(s.scanned_at).toLocaleTimeString()})
                  </option>
                ))}
              </select>
            )}
          </div>
        </div>
      </header>

      {current && (
        <>
          <div className="stats-grid">
            <div className="stat-card">
              <div className="stat-label">Overall QVS Score</div>
              <div className="stat-value" style={{ color: 'var(--primary)' }}>
                {Math.round(current.assets.reduce((acc, a) => acc + a.qvs_score, 0) / (current.assets.length || 1))}
              </div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Total Assets Scanned</div>
              <div className="stat-value">{current.summary.total_assets}</div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Critical Vulnerabilities</div>
              <div className="stat-value" style={{ color: 'var(--critical)' }}>{current.summary.critical}</div>
            </div>
            <div className="stat-card">
              <div className="stat-label">PQC Ready Assets</div>
              <div className="stat-value" style={{ color: 'var(--compliant)' }}>
                {current.summary.compliant + current.summary.certified}
              </div>
            </div>
          </div>

          <div className="cbom-container">
            <div style={{ padding: '1.5rem', borderBottom: '1px solid rgba(255,255,255,0.05)', display: 'flex', justifyContent: 'space-between' }}>
              <h2 style={{ margin: 0, fontSize: '1.25rem' }}>Cryptographic Bill of Materials (CBOM)</h2>
              <span style={{ color: 'var(--text-muted)' }}>Scan ID: {current.scan_id}</span>
            </div>
            <table>
              <thead>
                <tr>
                  <th>Endpoint</th>
                  <th>TLS Version</th>
                  <th>Cipher Suite</th>
                  <th>Key Exchange</th>
                  <th>QVS</th>
                  <th>PQC Status</th>
                  <th>Recommendation</th>
                </tr>
              </thead>
              <tbody>
                {current.assets.map((asset, idx) => (
                  <tr key={idx}>
                    <td style={{ fontWeight: 600 }}>{asset.endpoint}</td>
                    <td>{asset.tls_version}</td>
                    <td style={{ fontFamily: 'monospace', fontSize: '0.8rem' }}>{asset.cipher_suite}</td>
                    <td>{asset.key_exchange}</td>
                    <td>
                      <div className="qvs-bar">
                        <div 
                          className="qvs-progress" 
                          style={{ 
                            width: `${asset.qvs_score}%`, 
                            backgroundColor: asset.qvs_score > 80 ? 'var(--compliant)' : asset.qvs_score > 60 ? 'var(--warning)' : 'var(--critical)' 
                          }}
                        />
                      </div>
                    </td>
                    <td>{statusBadge(asset.label)}</td>
                    <td style={{ fontSize: '0.875rem', color: 'var(--text-muted)' }}>{asset.recommended_action}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {!current && !loading && (
        <div style={{ textAlign: 'center', padding: '5rem', opacity: 0.5 }}>
          <ShieldAlert size={64} style={{ marginBottom: '1rem' }} />
          <h3>No scan data available</h3>
          <p>Enter a target above to begin a quantum security audit.</p>
        </div>
      )}
    </div>
  );
}

export default App;
