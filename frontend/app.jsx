const { useState, useEffect, useMemo, useRef } = React;

const API_BASE = (window.location.protocol === 'file:' || !window.location.port)
  ? 'http://localhost:8000'
  : `${window.location.protocol}//${window.location.hostname}:8000`;

const CURRENCY_FMT = (amt, curr = 'INR') => {
  const val = Number(amt || 0);
  const symbol = curr === 'USD' ? '$' : (curr === 'EUR' ? '€' : (curr === 'GBP' ? '£' : '₹'));
  return `${symbol}${val.toLocaleString(undefined, { maximumFractionDigits: 2 })}`;
};

const RISK_BADGE_CLASS = (tier) => {
  const t = String(tier || 'UNKNOWN').toUpperCase();
  if (t === 'CRITICAL') return 'bg-rose-100 text-rose-800 border-rose-300';
  if (t === 'HIGH') return 'bg-red-100 text-red-800 border-red-200';
  if (t === 'MEDIUM') return 'bg-amber-100 text-amber-800 border-amber-200';
  if (t === 'LOW') return 'bg-emerald-100 text-emerald-800 border-emerald-200';
  return 'bg-slate-100 text-slate-700 border-slate-300';
};

const STATUS_BADGE_CLASS = (st) => {
  const s = String(st || '').toUpperCase();
  if (s === 'APPROVED' || s === 'COMPLETE' || s === 'VERIFIED') return 'bg-emerald-100 text-emerald-800 border-emerald-200';
  if (s === 'REJECTED' || s === 'FAILED' || s === 'ANALYSIS_FAILED') return 'bg-rose-100 text-rose-800 border-rose-200';
  if (s === 'INSUFFICIENT_DATA' || s === 'PARTIAL' || s === 'MANUAL_REVIEW_REQUIRED') return 'bg-amber-100 text-amber-800 border-amber-200';
  if (s === 'SAR_DRAFT_ELIGIBLE' || s === 'PENDING_ANALYST_REVIEW') return 'bg-blue-100 text-blue-800 border-blue-200';
  return 'bg-slate-100 text-slate-700 border-slate-200';
};

const BEHAV_LEVEL_BADGE = (lvl) => {
  const l = String(lvl || 'UNAVAILABLE').toUpperCase();
  if (l === 'EXTREME' || l === 'CRITICAL' || l === 'HIGH') return 'bg-rose-100 text-rose-800 border-rose-200';
  if (l === 'ELEVATED' || l === 'MODERATE' || l === 'MEDIUM' || l === 'DETECTED' || l === 'NEW') return 'bg-amber-100 text-amber-800 border-amber-200';
  if (l === 'LOW' || l === 'NORMAL' || l === 'NONE' || l === 'FAMILIAR' || l === 'MATURE' || l === 'SUFFICIENT' || l === 'PERSONAL') return 'bg-emerald-100 text-emerald-800 border-emerald-200';
  return 'bg-slate-100 text-slate-600 border-slate-200';
};

// ─────────────────────────────────────────────────────────────
// CYTOSCAPE.JS INTERACTIVE TRANSACTION GRAPH
// ─────────────────────────────────────────────────────────────
function CytoscapeTransactionGraph({ graphData, accounts, focusAccountIds }) {
  const containerRef = useRef(null);
  const cyRef = useRef(null);
  const wrapperRef = useRef(null);

  const rawNodes = graphData?.nodes || [];
  const rawEdges = graphData?.edges || [];
  const suspiciousPaths = graphData?.suspicious_paths || [];
  const hasSuspiciousEdges = useMemo(() => rawEdges.some(e => e.is_suspicious), [rawEdges]);

  const [directionFilter, setDirectionFilter] = useState('ALL');
  const [minAmount, setMinAmount] = useState(0);
  const [dateStart, setDateStart] = useState('');
  const [dateEnd, setDateEnd] = useState('');
  const [onlySuspicious, setOnlySuspicious] = useState(() => (graphData?.edges || []).some(e => e.is_suspicious));
  const [selectedPathIdx, setSelectedPathIdx] = useState('ALL');
  const [neighbourhoodNode, setNeighbourhoodNode] = useState('');
  const [selectedNode, setSelectedNode] = useState(null);
  const [selectedEdge, setSelectedEdge] = useState(null);
  const [isFullscreen, setIsFullscreen] = useState(false);

  useEffect(() => {
    setOnlySuspicious(rawEdges.some(e => e.is_suspicious));
    setSelectedPathIdx('ALL');
    setNeighbourhoodNode('');
    setSelectedNode(null);
    setSelectedEdge(null);
  }, [graphData]);

  const filteredData = useMemo(() => {
    const primarySet = new Set(focusAccountIds || []);
    const activePathNodes = new Set();
    const activePathTxns = new Set();
    if (selectedPathIdx !== 'ALL' && suspiciousPaths[Number(selectedPathIdx)]) {
      const p = suspiciousPaths[Number(selectedPathIdx)];
      (p.path || []).forEach(n => activePathNodes.add(String(n)));
      (p.evidence_txns || []).forEach(t => activePathTxns.add(String(t)));
    }

    const edges = rawEdges.filter(e => {
      if (Number(e.amount || 0) < Number(minAmount || 0)) return false;
      if (onlySuspicious && !e.is_suspicious) return false;
      if (selectedPathIdx !== 'ALL') {
        const matchTxn = activePathTxns.has(String(e.txn_id));
        const matchNodes = activePathNodes.has(String(e.source)) && activePathNodes.has(String(e.target));
        if (!matchTxn && !matchNodes) return false;
      }
      if (directionFilter === 'INCOMING' && primarySet.size > 0 && !primarySet.has(String(e.target))) return false;
      if (directionFilter === 'OUTGOING' && primarySet.size > 0 && !primarySet.has(String(e.source))) return false;
      if (dateStart && e.timestamp && e.timestamp.slice(0, 10) < dateStart) return false;
      if (dateEnd && e.timestamp && e.timestamp.slice(0, 10) > dateEnd) return false;
      if (neighbourhoodNode && e.source !== neighbourhoodNode && e.target !== neighbourhoodNode) return false;
      return true;
    });

    const usedNodeIds = new Set();
    edges.forEach(e => {
      usedNodeIds.add(String(e.source));
      usedNodeIds.add(String(e.target));
    });
    const nodes = rawNodes.filter(n => edges.length === 0 ? true : usedNodeIds.has(String(n.id)));
    return { nodes, edges };
  }, [rawNodes, rawEdges, suspiciousPaths, directionFilter, minAmount, dateStart, dateEnd, onlySuspicious, selectedPathIdx, neighbourhoodNode, focusAccountIds]);

  useEffect(() => {
    if (!containerRef.current || !window.cytoscape) return;
    if (filteredData.nodes.length === 0 && filteredData.edges.length === 0) {
      if (cyRef.current) {
        cyRef.current.destroy();
        cyRef.current = null;
      }
      return;
    }

    const elements = [
      ...filteredData.nodes.map(n => ({
        data: {
          id: String(n.id),
          label: n.label,
          node_type: n.node_type,
          is_internal: n.is_internal_account,
          is_suspicious: n.is_suspicious,
          in_degree: n.in_degree,
          out_degree: n.out_degree,
          total_inflow: n.total_inflow,
          total_outflow: n.total_outflow,
          account_type: n.account_type,
          country: n.country,
          currency: n.currency,
          account_status: n.account_status,
        }
      })),
      ...filteredData.edges.map(e => ({
        data: {
          id: String(e.txn_id || e.id),
          source: String(e.source),
          target: String(e.target),
          label: `${CURRENCY_FMT(e.amount, e.currency)}`,
          txn_id: e.txn_id,
          amount: e.amount,
          currency: e.currency,
          timestamp: e.timestamp,
          txn_type: e.txn_type,
          transaction_type: e.transaction_type,
          channel: e.channel,
          status: e.status,
          origin_country: e.origin_country,
          destination_country: e.destination_country,
          country: e.country,
          reference_id: e.reference_id,
          is_suspicious: e.is_suspicious,
        }
      }))
    ];

    const cy = window.cytoscape({
      container: containerRef.current,
      elements,
      style: [
        {
          selector: 'node',
          style: {
            'label': 'data(label)',
            'text-valign': 'bottom',
            'text-margin-y': 8,
            'font-size': '12px',
            'font-weight': '700',
            'color': '#0f172a',
            'text-background-color': '#f8fafc',
            'text-background-opacity': 0.9,
            'text-background-padding': '3px',
            'background-color': '#e0f2fe',
            'border-width': 2.5,
            'border-color': '#0284c7',
            'width': 50,
            'height': 50,
          }
        },
        {
          selector: 'node[?is_internal]',
          style: {
            'background-color': '#dbeafe',
            'border-color': '#2563eb',
            'shape': 'round-rectangle',
            'width': 64,
            'height': 46,
          }
        },
        {
          selector: 'node[?is_suspicious]',
          style: {
            'background-color': '#fee2e2',
            'border-color': '#dc2626',
            'border-width': 3.5,
          }
        },
        {
          selector: 'edge',
          style: {
            'width': 2.5,
            'line-color': '#94a3b8',
            'target-arrow-color': '#64748b',
            'target-arrow-shape': 'triangle',
            'arrow-scale': 1.25,
            'curve-style': 'bezier',
            'control-point-step-size': 42,
            'label': 'data(label)',
            'font-size': '10px',
            'text-rotation': 'autorotate',
            'text-background-color': '#ffffff',
            'text-background-opacity': 0.92,
            'text-background-padding': '3px',
            'color': '#334155',
          }
        },
        {
          selector: 'edge[?is_suspicious]',
          style: {
            'width': 3.5,
            'line-color': '#ef4444',
            'target-arrow-color': '#dc2626',
            'color': '#b91c1c',
            'font-weight': 'bold',
          }
        },
        {
          selector: ':selected',
          style: {
            'border-color': '#7c3aed',
            'line-color': '#7c3aed',
            'target-arrow-color': '#7c3aed',
            'border-width': 4.5,
          }
        }
      ],
      layout: filteredData.nodes.length <= 14 ? {
        name: 'breadthfirst',
        directed: true,
        padding: 50,
        spacingFactor: 1.85,
        avoidOverlap: true,
        animate: false,
      } : {
        name: 'cose',
        padding: 55,
        nodeRepulsion: 18000,
        idealEdgeLength: 170,
        edgeElasticity: 100,
        gravity: 0.25,
        numIter: 1200,
        animate: false,
      }
    });

    cy.fit(undefined, 45);

    cy.on('tap', 'node', (evt) => {
      const d = evt.target.data();
      setSelectedNode(d);
      setSelectedEdge(null);
    });
    cy.on('tap', 'edge', (evt) => {
      const d = evt.target.data();
      setSelectedEdge(d);
      setSelectedNode(null);
    });

    cyRef.current = cy;
    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, [filteredData]);

  const handleResetGraph = () => {
    setDirectionFilter('ALL');
    setMinAmount(0);
    setDateStart('');
    setDateEnd('');
    setOnlySuspicious(false);
    setSelectedPathIdx('ALL');
    setNeighbourhoodNode('');
    if (cyRef.current) {
      cyRef.current.fit(undefined, 30);
    }
  };

  const handleExportPng = () => {
    if (!cyRef.current) return;
    const png64 = cyRef.current.png({ bg: '#ffffff', full: true, scale: 2 });
    const a = document.createElement('a');
    a.href = png64;
    a.download = 'aml_transaction_graph.png';
    a.click();
  };

  const handleExportJson = () => {
    const blob = new Blob([JSON.stringify(filteredData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'aml_transaction_graph.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  const toggleFullscreen = () => {
    if (!wrapperRef.current) return;
    if (!document.fullscreenElement) {
      wrapperRef.current.requestFullscreen?.().then(() => setIsFullscreen(true)).catch(() => setIsFullscreen(true));
    } else {
      document.exitFullscreen?.().then(() => setIsFullscreen(false)).catch(() => setIsFullscreen(false));
    }
  };

  const accLookup = useMemo(() => {
    const map = {};
    (accounts || []).forEach(a => { map[a.account_id] = a; });
    return map;
  }, [accounts]);

  return (
    <div ref={wrapperRef} className={`bg-white border border-slate-200 rounded-xl p-4 shadow-sm space-y-3 ${isFullscreen ? 'fixed inset-0 z-50 overflow-auto' : ''}`}>
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-200">
        <div>
          <h3 className="text-sm font-bold text-slate-900">Interactive Transaction Network (Cytoscape.js)</h3>
          <p className="text-[11px] text-slate-500">
            Nodes: {filteredData.nodes.length} &bull; Settled Edges: {filteredData.edges.length} &bull; Click any node or edge to inspect actual PostgreSQL records
          </p>
        </div>
        <div className="flex flex-wrap gap-1.5">
          <button onClick={() => cyRef.current?.zoom(cyRef.current.zoom() * 1.2)} className="px-2.5 py-1 text-xs bg-slate-100 hover:bg-slate-200 rounded border border-slate-300 font-medium">+ Zoom</button>
          <button onClick={() => cyRef.current?.zoom(cyRef.current.zoom() * 0.8)} className="px-2.5 py-1 text-xs bg-slate-100 hover:bg-slate-200 rounded border border-slate-300 font-medium">- Zoom</button>
          <button onClick={handleResetGraph} className="px-2.5 py-1 text-xs bg-slate-100 hover:bg-slate-200 rounded border border-slate-300 font-medium">Reset</button>
          <button onClick={toggleFullscreen} className="px-2.5 py-1 text-xs bg-slate-100 hover:bg-slate-200 rounded border border-slate-300 font-medium">{isFullscreen ? 'Exit Fullscreen' : 'Fullscreen'}</button>
          <button onClick={handleExportPng} className="px-2.5 py-1 text-xs bg-blue-50 hover:bg-blue-100 text-blue-700 rounded border border-blue-200 font-semibold">Export PNG</button>
          <button onClick={handleExportJson} className="px-2.5 py-1 text-xs bg-blue-50 hover:bg-blue-100 text-blue-700 rounded border border-blue-200 font-semibold">Export JSON</button>
        </div>
      </div>

      {/* Filters Row */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2 text-xs bg-slate-50 p-2.5 rounded-lg border border-slate-200">
        <div>
          <label className="block text-[10px] font-semibold text-slate-500 uppercase mb-0.5">Direction</label>
          <select value={directionFilter} onChange={e => setDirectionFilter(e.target.value)} className="w-full bg-white border border-slate-300 rounded px-2 py-1 text-xs">
            <option value="ALL">All Flows</option>
            <option value="INCOMING">Incoming Only</option>
            <option value="OUTGOING">Outgoing Only</option>
          </select>
        </div>
        <div>
          <label className="block text-[10px] font-semibold text-slate-500 uppercase mb-0.5">Min Amount</label>
          <input type="number" value={minAmount} onChange={e => setMinAmount(Number(e.target.value || 0))} className="w-full bg-white border border-slate-300 rounded px-2 py-1 text-xs" placeholder="0" />
        </div>
        <div>
          <label className="block text-[10px] font-semibold text-slate-500 uppercase mb-0.5">From Date</label>
          <input type="date" value={dateStart} onChange={e => setDateStart(e.target.value)} className="w-full bg-white border border-slate-300 rounded px-2 py-1 text-xs" />
        </div>
        <div>
          <label className="block text-[10px] font-semibold text-slate-500 uppercase mb-0.5">To Date</label>
          <input type="date" value={dateEnd} onChange={e => setDateEnd(e.target.value)} className="w-full bg-white border border-slate-300 rounded px-2 py-1 text-xs" />
        </div>
        <div>
          <label className="block text-[10px] font-semibold text-slate-500 uppercase mb-0.5">Suspicious Path</label>
          <select value={selectedPathIdx} onChange={e => setSelectedPathIdx(e.target.value)} className="w-full bg-white border border-slate-300 rounded px-2 py-1 text-xs">
            <option value="ALL">All Graph Paths</option>
            {suspiciousPaths.map((p, idx) => (
              <option key={idx} value={String(idx)}>{p.finding_code} ({(p.path || []).length} nodes)</option>
            ))}
          </select>
        </div>
        <div>
          <label className="block text-[10px] font-semibold text-slate-500 uppercase mb-0.5">Neighbourhood</label>
          <select value={neighbourhoodNode} onChange={e => setNeighbourhoodNode(e.target.value)} className="w-full bg-white border border-slate-300 rounded px-2 py-1 text-xs">
            <option value="">Full Ego Network</option>
            {rawNodes.map(n => (
              <option key={n.id} value={n.id}>{n.id}</option>
            ))}
          </select>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-600">
        <div className="flex items-center space-x-2">
          <button
            onClick={() => setOnlySuspicious(v => !v)}
            className={`px-3 py-1 rounded-full font-semibold border transition-colors ${onlySuspicious ? 'bg-red-600 text-white border-red-700' : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-100'}`}
          >
            {onlySuspicious
              ? `Suspicious Flows Only (${filteredData.edges.length} of ${rawEdges.length} edges)`
              : `All Settled Flows (${filteredData.edges.length} of ${rawEdges.length} edges)`}
          </button>
          {hasSuspiciousEdges && !onlySuspicious && (
            <span className="text-amber-700 font-medium">Tip: Switch to Suspicious Flows Only for a cleaner view.</span>
          )}
        </div>
        <div className="flex items-center space-x-4">
          <span className="flex items-center space-x-1"><span className="w-2.5 h-2.5 rounded bg-blue-200 border border-blue-600 inline-block"></span><span>Internal Account</span></span>
          <span className="flex items-center space-x-1"><span className="w-2.5 h-2.5 rounded-full bg-sky-100 border border-sky-600 inline-block"></span><span>External Counterparty</span></span>
          <span className="flex items-center space-x-1"><span className="w-2.5 h-2.5 rounded-full bg-red-100 border-2 border-red-600 inline-block"></span><span>Flagged Evidence</span></span>
        </div>
      </div>

      {/* Main Graph + Inspector Split */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-9 border border-slate-200 rounded-lg bg-slate-50 relative" style={{ height: isFullscreen ? '82vh' : '640px' }}>
          {filteredData.edges.length === 0 ? (
            <div className="h-full flex flex-col items-center justify-center text-xs text-slate-500 p-6 text-center">
              <div className="font-bold text-slate-700 mb-1">No Valid Settled Graph Edges Available</div>
              <p>Either no settled transactions matched the filters, or counterparty/timestamp records were incomplete (no synthetic nodes fabricated).</p>
            </div>
          ) : (
            <div ref={containerRef} className="w-full h-full" />
          )}
        </div>

        {/* Node / Edge Inspector */}
        <div className="lg:col-span-3 border border-slate-200 rounded-lg bg-slate-50 p-4 text-xs space-y-3 overflow-y-auto" style={{ maxHeight: isFullscreen ? '82vh' : '640px' }}>
          <div className="font-bold text-slate-800 uppercase tracking-wider text-[11px] border-b border-slate-200 pb-2">
            Database Record Inspector
          </div>
          {selectedNode ? (
            <div className="space-y-2">
              <div className="font-mono font-bold text-blue-700 text-sm">{selectedNode.id}</div>
              <div className="grid grid-cols-2 gap-2">
                <div className="bg-white p-2 rounded border border-slate-200"><span className="text-[10px] text-slate-400 block">Type</span><strong>{selectedNode.node_type}</strong></div>
                <div className="bg-white p-2 rounded border border-slate-200"><span className="text-[10px] text-slate-400 block">Country</span><strong>{selectedNode.country || 'N/A'}</strong></div>
                <div className="bg-white p-2 rounded border border-slate-200"><span className="text-[10px] text-slate-400 block">Total Inflow</span><strong className="text-emerald-700">{CURRENCY_FMT(selectedNode.total_inflow, selectedNode.currency || 'INR')}</strong></div>
                <div className="bg-white p-2 rounded border border-slate-200"><span className="text-[10px] text-slate-400 block">Total Outflow</span><strong className="text-rose-700">{CURRENCY_FMT(selectedNode.total_outflow, selectedNode.currency || 'INR')}</strong></div>
              </div>
              {accLookup[selectedNode.id] && (
                <div className="bg-white p-2.5 rounded border border-slate-200 space-y-1">
                  <div className="font-semibold text-slate-700">Verified DB Account Metadata</div>
                  <div>Account Type: <strong>{accLookup[selectedNode.id].account_type}</strong></div>
                  <div>Status: <strong>{accLookup[selectedNode.id].account_status || 'ACTIVE'}</strong></div>
                  <div>Ownership: <strong>{accLookup[selectedNode.id].ownership_role || 'PRIMARY_HOLDER'}</strong></div>
                  <div>Currency: <strong>{accLookup[selectedNode.id].currency || 'INR'}</strong></div>
                </div>
              )}
              <button
                onClick={() => setNeighbourhoodNode(neighbourhoodNode === selectedNode.id ? '' : selectedNode.id)}
                className="w-full py-1.5 bg-blue-600 text-white rounded font-semibold text-xs hover:bg-blue-700"
              >
                {neighbourhoodNode === selectedNode.id ? 'Show Full Network' : 'Explore 1-Hop Neighbourhood'}
              </button>
            </div>
          ) : selectedEdge ? (
            <div className="space-y-2">
              <div className="font-mono font-bold text-blue-700 text-sm">{selectedEdge.txn_id}</div>
              <div className="bg-white p-2.5 rounded border border-slate-200 space-y-1.5">
                <div><strong>Direction:</strong> <span className="font-mono">{selectedEdge.source} &rarr; {selectedEdge.target}</span></div>
                <div><strong>Amount:</strong> <span className="font-bold text-slate-900">{CURRENCY_FMT(selectedEdge.amount, selectedEdge.currency)} ({selectedEdge.currency})</span></div>
                <div><strong>Timestamp:</strong> <span className="font-mono">{selectedEdge.timestamp}</span></div>
                <div><strong>Type / Channel:</strong> {selectedEdge.transaction_type} ({selectedEdge.channel})</div>
                <div><strong>Status:</strong> <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${STATUS_BADGE_CLASS(selectedEdge.status)}`}>{selectedEdge.status}</span></div>
                <div><strong>Corridor:</strong> {selectedEdge.origin_country || '?'} &rarr; {selectedEdge.destination_country || selectedEdge.country || '?'}</div>
                {selectedEdge.reference_id && <div><strong>Reference ID:</strong> <span className="font-mono">{selectedEdge.reference_id}</span></div>}
              </div>
            </div>
          ) : (
            <p className="text-slate-500">Click any account node or transaction arrow in the graph to inspect its verified PostgreSQL record.</p>
          )}
        </div>
      </div>
    </div>
  );
}

// ─────────────────────────────────────────────────────────────
// DATABASE-FIRST NEW INVESTIGATION PAGE (PHASE 9)
// ─────────────────────────────────────────────────────────────
function NewInvestigationView({ token, onInvestigationCreated }) {
  const [search, setSearch] = useState('');
  const [customers, setCustomers] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [selectedCustomerId, setSelectedCustomerId] = useState('');
  const [selectedAlertId, setSelectedAlertId] = useState('');
  const [lookbackDays, setLookbackDays] = useState(365);
  const [readiness, setReadiness] = useState(null);
  const [loadingReadiness, setLoadingReadiness] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');

  const loadCustomersAndAlerts = async (q = '') => {
    try {
      const [custRes, altRes] = await Promise.all([
        fetch(`${API_BASE}/customers?search=${encodeURIComponent(q)}`, { headers: { Authorization: `Bearer ${token}` } }),
        fetch(`${API_BASE}/alerts`, { headers: { Authorization: `Bearer ${token}` } }),
      ]);
      if (custRes.ok) {
        const custData = await custRes.json();
        setCustomers(custData);
        if (!selectedCustomerId && custData.length > 0) {
          setSelectedCustomerId(custData[0].customer_id);
        }
      }
      if (altRes.ok) {
        setAlerts(await altRes.json());
      }
    } catch (e) {
      setErrorMsg('Failed loading customers/alerts from PostgreSQL: ' + e.message);
    }
  };

  useEffect(() => {
    loadCustomersAndAlerts('');
  }, [token]);

  useEffect(() => {
    if (!selectedCustomerId) return;
    const loadReadiness = async () => {
      setLoadingReadiness(true);
      setErrorMsg('');
      try {
        const res = await fetch(`${API_BASE}/customers/${encodeURIComponent(selectedCustomerId)}/readiness`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (res.ok) {
          setReadiness(await res.json());
        } else {
          const err = await res.json().catch(() => ({}));
          setErrorMsg(err.detail || 'Could not load customer readiness');
          setReadiness(null);
        }
      } catch (e) {
        setErrorMsg(e.message);
      } finally {
        setLoadingReadiness(false);
      }
    };
    loadReadiness();
  }, [selectedCustomerId, token]);

  const handleSelectAlert = (a) => {
    setSelectedCustomerId(a.customer_id);
    setSelectedAlertId(a.alert_id);
    if (a.lookback_days) setLookbackDays(a.lookback_days);
  };

  const handleStartInvestigation = async () => {
    if (!selectedCustomerId) {
      setErrorMsg('Select a customer from the database first.');
      return;
    }
    setSubmitting(true);
    setErrorMsg('');
    try {
      const res = await fetch(`${API_BASE}/investigations`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          customer_id: selectedCustomerId,
          alert_id: selectedAlertId || null,
          lookback_days: Number(lookbackDays || 365),
        }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.detail || `Investigation failed (${res.status})`);
      }
      const created = await res.json();
      onInvestigationCreated(created);
    } catch (e) {
      setErrorMsg(e.message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="max-w-6xl mx-auto space-y-6">
      <div className="bg-white border border-slate-200 rounded-xl p-6 shadow-sm">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-lg font-bold text-slate-900">New AML Investigation (Database-First)</h2>
            <p className="text-xs text-slate-500 mt-1">
              Select a customer or open monitoring alert from PostgreSQL. The detection engine retrieves KYC, accounts, and transactions directly and discovers typologies without user-supplied labels.
            </p>
          </div>
          <span className="text-xs px-3 py-1 rounded-full bg-emerald-50 text-emerald-700 font-semibold border border-emerald-200">
            Zero Caller Typology Leakage
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left: Customer Search & Open Alerts */}
        <div className="lg:col-span-6 space-y-4">
          <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-bold text-slate-800 uppercase tracking-wider">1. Search &amp; Select Customer</h3>
              <span className="text-[11px] text-slate-400">{customers.length} in DB</span>
            </div>
            <div className="flex space-x-2">
              <input
                type="text"
                value={search}
                onChange={e => setSearch(e.target.value)}
                placeholder="Search customer ID, name, or occupation..."
                className="flex-1 border border-slate-300 rounded-lg px-3 py-1.5 text-xs focus:outline-none focus:ring-2 focus:ring-blue-500"
              />
              <button onClick={() => loadCustomersAndAlerts(search)} className="px-3 py-1.5 bg-slate-100 hover:bg-slate-200 border border-slate-300 rounded-lg text-xs font-semibold">
                Search
              </button>
            </div>
            <div className="max-h-60 overflow-y-auto divide-y divide-slate-100 border border-slate-200 rounded-lg">
              {customers.map(c => (
                <div
                  key={c.customer_id}
                  onClick={() => { setSelectedCustomerId(c.customer_id); setSelectedAlertId(''); }}
                  className={`p-3 cursor-pointer text-xs flex items-center justify-between transition ${
                    selectedCustomerId === c.customer_id ? 'bg-blue-50 border-l-4 border-l-blue-600' : 'hover:bg-slate-50'
                  }`}
                >
                  <div>
                    <div className="font-bold text-slate-900 flex items-center space-x-2">
                      <span>{c.full_name || c.name}</span>
                      {c.is_demo && <span className="text-[9px] px-1.5 py-0.5 rounded bg-purple-100 text-purple-800 font-bold">DEMO DATA</span>}
                    </div>
                    <div className="text-[11px] text-slate-500 font-mono">
                      {c.customer_id} &bull; {c.occupation} &bull; {c.account_count} acct(s) &bull; {c.transaction_count} txn(s)
                    </div>
                  </div>
                  <span className={`text-[10px] px-2 py-0.5 rounded font-semibold border ${STATUS_BADGE_CLASS(c.kyc_verification_status)}`}>
                    KYC: {c.kyc_verification_status || 'MISSING'}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-3">
            <h3 className="text-xs font-bold text-slate-800 uppercase tracking-wider">2. Or Select Existing Monitoring Alert</h3>
            {alerts.length === 0 ? (
              <p className="text-xs text-slate-500">No open alerts in PostgreSQL.</p>
            ) : (
              <div className="max-h-48 overflow-y-auto divide-y divide-slate-100 border border-slate-200 rounded-lg">
                {alerts.map(a => (
                  <div
                    key={a.alert_id}
                    onClick={() => handleSelectAlert(a)}
                    className={`p-3 cursor-pointer text-xs transition ${
                      selectedAlertId === a.alert_id ? 'bg-blue-50 border-l-4 border-l-blue-600' : 'hover:bg-slate-50'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-bold text-blue-700">{a.alert_id}</span>
                      <span className="text-[10px] px-2 py-0.5 rounded bg-slate-100 text-slate-600">{a.source_system}</span>
                    </div>
                    <div className="text-[11px] text-slate-600 mt-0.5">
                      Customer: <strong>{a.customer_name || a.customer_id}</strong> ({a.customer_id})
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Right: Data Readiness Summary & Launch */}
        <div className="lg:col-span-6 space-y-4">
          <div className="bg-white border border-slate-200 rounded-xl p-6 shadow-sm space-y-4">
            <h3 className="text-xs font-bold text-slate-800 uppercase tracking-wider">3. Database Readiness Summary</h3>

            {loadingReadiness ? (
              <div className="text-xs text-slate-500 py-8 text-center">Checking PostgreSQL records...</div>
            ) : readiness ? (
              <div className="space-y-4 text-xs">
                <div className="p-3 bg-slate-50 rounded-lg border border-slate-200 flex items-center justify-between">
                  <div>
                    <div className="font-bold text-slate-900 text-sm">{readiness.customer?.full_name}</div>
                    <div className="text-[11px] text-slate-500">
                      {readiness.customer_id} &bull; {readiness.customer?.occupation} &bull; Declared Income: {CURRENCY_FMT(readiness.customer?.declared_income)}/mo
                    </div>
                  </div>
                  <span className={`px-2.5 py-1 rounded text-[11px] font-bold border ${RISK_BADGE_CLASS(readiness.customer?.risk_rating)}`}>
                    Onboarding: {readiness.customer?.risk_rating}
                  </span>
                </div>

                <div className="grid grid-cols-2 gap-2.5">
                  {[
                    { label: 'Customer Record', ok: readiness.customer_record_available, detail: 'Verified in PostgreSQL' },
                    { label: 'KYC Verification', ok: readiness.kyc_available && readiness.kyc_verification_status === 'VERIFIED', detail: `${readiness.kyc_verification_status} (${readiness.kyc?.identity_document_reference || 'N/A'})` },
                    { label: 'Accounts Available', ok: readiness.accounts_available, detail: `${readiness.account_count} account(s)` },
                    { label: 'Transaction History', ok: readiness.transaction_history_available, detail: `${readiness.settled_transactions} settled / ${readiness.total_transactions} total` },
                    { label: 'Counterparty Data', ok: readiness.counterparty_data_available, detail: `${readiness.missing_counterparty_transactions} missing` },
                    { label: 'Graph Analysis Ready', ok: readiness.graph_analysis_ready, detail: readiness.graph_analysis_ready ? 'Ready for MultiDiGraph' : 'Limited / Incomplete' },
                  ].map((item, i) => (
                    <div key={i} className={`p-2.5 rounded-lg border ${item.ok ? 'bg-emerald-50/60 border-emerald-200' : 'bg-amber-50/70 border-amber-200'}`}>
                      <div className="flex items-center justify-between font-semibold text-slate-800">
                        <span>{item.label}</span>
                        <span>{item.ok ? '✔' : '⚠'}</span>
                      </div>
                      <div className="text-[11px] text-slate-600 mt-0.5">{item.detail}</div>
                    </div>
                  ))}
                </div>

                {readiness.missing_items && readiness.missing_items.length > 0 && (
                  <div className="p-3 bg-amber-50 border border-amber-200 rounded-lg space-y-1">
                    <div className="font-bold text-amber-900">Data Completeness Caveats</div>
                    {readiness.missing_items.map((m, idx) => (
                      <div key={idx} className="text-[11px] text-amber-800">&bull; {m}</div>
                    ))}
                  </div>
                )}

                <div className="flex items-center justify-between pt-2 border-t border-slate-200">
                  <div>
                    <label className="block text-[11px] font-semibold text-slate-600 mb-1">Lookback Window</label>
                    <select value={lookbackDays} onChange={e => setLookbackDays(Number(e.target.value))} className="border border-slate-300 rounded-lg px-3 py-1.5 text-xs bg-white">
                      <option value={30}>30 days</option>
                      <option value={90}>90 days</option>
                      <option value={180}>180 days</option>
                      <option value={365}>365 days (Default)</option>
                    </select>
                  </div>
                  <button
                    onClick={handleStartInvestigation}
                    disabled={submitting || !selectedCustomerId}
                    className="px-6 py-2.5 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-bold shadow-sm transition disabled:opacity-50"
                  >
                    {submitting ? 'Running Independent Detectors...' : 'Start Investigation'}
                  </button>
                </div>
              </div>
            ) : (
              <div className="text-xs text-slate-500">Select a customer on the left to check database readiness.</div>
            )}

            {errorMsg && (
              <div className="p-3 bg-red-50 border border-red-200 rounded-lg text-xs text-red-700">{errorMsg}</div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

// ─────────────────────────────────────────────────────────────
// PROFESSIONAL AML INVESTIGATION STUDIO (PHASE 10)
// ─────────────────────────────────────────────────────────────
function InvestigationStudio({ caseData, onBack, onRefresh, token }) {
  const [studioTab, setStudioTab] = useState('overview');
  const [fullData, setFullData] = useState(caseData);
  const [graphData, setGraphData] = useState(caseData.graph_snapshot || null);
  const [selectedTxnId, setSelectedTxnId] = useState('');
  const [reviewComment, setReviewComment] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [alertNotice, setAlertNotice] = useState('');
  const [downloadingPdf, setDownloadingPdf] = useState(false);
  const [replaying, setReplaying] = useState(false);
  const [replayResult, setReplayResult] = useState(null);

  useEffect(() => {
    setFullData(caseData);
    setGraphData(caseData.graph_snapshot || null);
    const loadFull = async () => {
      try {
        const [invRes, gRes] = await Promise.all([
          fetch(`${API_BASE}/investigations/${caseData.case_id}`, { headers: { Authorization: `Bearer ${token}` } }),
          fetch(`${API_BASE}/investigations/${caseData.case_id}/graph`, { headers: { Authorization: `Bearer ${token}` } }),
        ]);
        if (invRes.ok) setFullData(await invRes.json());
        if (gRes.ok) setGraphData(await gRes.json());
      } catch (e) {
        console.warn('Could not load extended investigation details:', e);
      }
    };
    if (caseData?.case_id) loadFull();
  }, [caseData?.case_id, token]);

  const payload = fullData.alert_payload || {};
  const enrichment = payload.enrichment || {};
  const customer = fullData.customer || enrichment.customer_profile || {};
  const kyc = (fullData.kyc_records && fullData.kyc_records[0]) || enrichment.kyc || null;
  const accounts = fullData.accounts || enrichment.customer_accounts || enrichment.accounts || [];
  const transactions = fullData.transactions || enrichment.network_transactions || enrichment.transactions || [];
  const run = fullData.latest_analysis_run || payload.analysis_run || {};
  const findings = run.findings || fullData.evidence_pack?.findings || [];
  const detectorResults = run.detector_results || {};
  const flowMatching = fullData.flow_matching || run.flow_matching || fullData.evidence_pack?.inferred_fund_flows || {};
  const completeness = fullData.data_completeness || run.data_completeness || {};
  const finalSar = fullData.final_sar || {};
  const narrative = finalSar.narrative || '';
  const policyDec = run.policy_decision || {};
  const behav = fullData.evidence_pack?.behavioural_profile
    || payload.evidence_pack?.behavioural_profile
    || run.behavioural_profile
    || enrichment.behavioural_profile
    || payload.behavioural_profile
    || null;
  const isoDet = detectorResults.isolation_forest || {};
  const peerDrivers = isoDet.peer_drivers || isoDet.evidence?.peer_drivers || behav?.peer_drivers || [];

  const hybridScore = typeof fullData.risk_score === 'number' ? fullData.risk_score : (typeof run.composite_score === 'number' ? run.composite_score : null);
  const riskTier = fullData.risk_level || run.risk_tier || 'UNKNOWN';
  const discoveredTypologies = [...new Set(findings.map(f => f.typology || f.finding_code).filter(Boolean))];

  const handleDecision = async (decision) => {
    if (!reviewComment.trim() || reviewComment.trim().length < 10) {
      setAlertNotice('Please enter investigation remarks (at least 10 characters).');
      return;
    }
    setIsSubmitting(true);
    setAlertNotice('');
    try {
      const res = await fetch(`${API_BASE}/cases/${fullData.case_id}/review`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ decision, comment: reviewComment }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.detail || 'Review submission failed');
      }
      const updated = await res.json();
      setFullData(prev => ({ ...prev, ...updated }));
      setAlertNotice(`Review recorded (${decision}). Audit ledger updated.`);
      if (onRefresh) onRefresh();
    } catch (e) {
      setAlertNotice('Error: ' + e.message);
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleDownloadPdf = async () => {
    setDownloadingPdf(true);
    try {
      const res = await fetch(`${API_BASE}/cases/${fullData.case_id}/export/pdf`, { headers: { Authorization: `Bearer ${token}` } });
      if (!res.ok) throw new Error('PDF generation failed');
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `SAR_${fullData.alert_id || fullData.case_id}.pdf`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      alert(e.message);
    } finally {
      setDownloadingPdf(false);
    }
  };

  const handleReplay = async () => {
    setReplaying(true);
    try {
      const res = await fetch(`${API_BASE}/cases/${fullData.case_id}/replay`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      });
      if (res.ok) setReplayResult(await res.json());
    } finally {
      setReplaying(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Top Studio Header */}
      <div className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center space-x-3">
          <button onClick={onBack} className="px-3 py-1.5 rounded-lg border border-slate-300 text-slate-700 hover:bg-slate-50 text-xs font-semibold">
            &larr; Back
          </button>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-bold text-slate-900 text-base">{fullData.alert_id || fullData.case_id}</span>
              {fullData.is_demo && (
                <span className="text-[10px] px-2 py-0.5 rounded bg-purple-100 text-purple-800 font-bold border border-purple-300">
                  DEMO DATA ({fullData.demo_scenario_id})
                </span>
              )}
              <span className={`text-xs px-2.5 py-0.5 rounded-full font-bold border ${RISK_BADGE_CLASS(riskTier)}`}>
                {riskTier} ({hybridScore !== null ? `${(hybridScore * 100).toFixed(1)}%` : 'N/A'})
              </span>
              <span className={`text-xs px-2.5 py-0.5 rounded-full font-semibold border ${STATUS_BADGE_CLASS(fullData.status)}`}>
                {fullData.status}
              </span>
            </div>
            <p className="text-xs text-slate-500 mt-0.5">
              Subject: <strong className="text-slate-800">{customer.full_name || customer.name || payload.customer_name || 'N/A'}</strong> ({fullData.customer_id || payload.customer_id}) &bull; Discovered: {discoveredTypologies.length > 0 ? discoveredTypologies.slice(0, 3).join(', ') : 'None'}
            </p>
          </div>
        </div>
        <div className="flex items-center space-x-2">
          <button onClick={handleDownloadPdf} disabled={downloadingPdf} className="px-3.5 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-bold shadow-sm disabled:opacity-50">
            {downloadingPdf ? 'Generating...' : 'Export SAR PDF'}
          </button>
        </div>
      </div>

      {/* Studio Navigation Tabs */}
      <div className="flex flex-wrap gap-1.5 bg-white p-2 rounded-xl border border-slate-200 shadow-xs">
        {[
          { id: 'overview', label: 'Overview & Risk Breakdown' },
          { id: 'behaviour', label: `Behavioural Intelligence${behav?.history_quality?.status ? ` (${behav.history_quality.status})` : ''}` },
          { id: 'kyc', label: 'Customer, KYC & Flow Matching' },
          { id: 'graph', label: 'Interactive Transaction Graph' },
          { id: 'findings', label: `Detector Findings (${findings.length}) & Timeline` },
          { id: 'sar', label: 'SAR Narrative, Review & Audit Trail' },
        ].map(t => (
          <button
            key={t.id}
            onClick={() => setStudioTab(t.id)}
            className={`px-3.5 py-2 rounded-lg text-xs font-semibold transition ${
              studioTab === t.id ? 'bg-blue-600 text-white shadow-xs' : 'text-slate-600 hover:bg-slate-100'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* TAB A/J/K: OVERVIEW & HYBRID RISK BREAKDOWN */}
      {studioTab === 'overview' && (
        <div className="space-y-5">
          {/* Data Limitations Banner */}
          {((completeness.limitations && completeness.limitations.length > 0) || (run.warnings && run.warnings.length > 0)) && (
            <div className="bg-amber-50 border border-amber-200 rounded-xl p-4 text-xs text-amber-900 space-y-1">
              <div className="font-bold">Data Completeness &amp; Execution Warnings</div>
              {[...(completeness.limitations || []), ...(run.warnings || [])].map((w, i) => (
                <div key={i}>&bull; {w}</div>
              ))}
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            {/* Hybrid Risk Breakdown */}
            <div className="lg:col-span-7 bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-bold text-slate-900">Hybrid Multi-Detector Risk Breakdown</h3>
                <span className="text-xs font-mono text-slate-500">0.35 Rules + 0.25 IsolationForest + 0.40 Graph</span>
              </div>
              <div className="grid grid-cols-3 gap-3">
                {['rules_engine', 'isolation_forest', 'graph_detector'].map(detKey => {
                  const det = detectorResults[detKey] || {};
                  const label = detKey === 'rules_engine' ? 'Rules Engine (35%)' : detKey === 'isolation_forest' ? 'Isolation Forest (25%)' : 'Graph Detector (40%)';
                  return (
                    <div key={detKey} className="p-3 bg-slate-50 rounded-lg border border-slate-200 space-y-1.5 text-xs">
                      <div className="font-bold text-slate-800">{label}</div>
                      <span className={`inline-block text-[10px] px-2 py-0.5 rounded font-semibold border ${STATUS_BADGE_CLASS(det.status)}`}>
                        {det.status || 'UNKNOWN'}
                      </span>
                      <div className="text-lg font-black text-slate-900">
                        {typeof det.normalized_score === 'number' ? det.normalized_score.toFixed(2) : 'N/A'}
                      </div>
                      <div className="text-[11px] text-slate-500">
                        Contribution: <strong>{typeof det.score_contribution === 'number' ? det.score_contribution.toFixed(3) : '0.000'}</strong> &bull; {(det.findings || []).length} finding(s)
                      </div>
                      {det.error_message && <div className="text-[10px] text-rose-700 font-semibold">{det.error_message}</div>}
                    </div>
                  );
                })}
              </div>

              <div className="p-3.5 bg-slate-50 rounded-lg border border-slate-200 text-xs space-y-1">
                <div className="font-bold text-slate-800">Policy Decision: {run.policy_action || policyDec.action || 'N/A'}</div>
                {(policyDec.rationale || []).map((r, i) => (
                  <div key={i} className="text-slate-600">&bull; {r}</div>
                ))}
              </div>
            </div>

            {/* Historical Behaviour Comparison */}
            <div className="lg:col-span-5 bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-3 text-xs">
              <h3 className="text-sm font-bold text-slate-900">Historical Behaviour Comparison</h3>
              <div className="divide-y divide-slate-100">
                <div className="py-2 flex justify-between"><span className="text-slate-500">Declared Monthly Income</span><strong>{CURRENCY_FMT(customer.declared_income || customer.monthly_income)}</strong></div>
                <div className="py-2 flex justify-between"><span className="text-slate-500">Historical Monthly Deposit Avg</span><strong>{CURRENCY_FMT(enrichment.historical_avg)} ({enrichment.observed_months_count || 0} mo)</strong></div>
                <div className="py-2 flex justify-between"><span className="text-slate-500">Alert Window Inflow</span><strong>{CURRENCY_FMT(enrichment.alert_window_total_inflow)}</strong></div>
                <div className="py-2 flex justify-between"><span className="text-slate-500">Deviation vs Baseline</span><strong className="text-blue-700">{enrichment.deviation_percent !== null && enrichment.deviation_percent !== undefined ? `${enrichment.deviation_percent}%` : 'N/A'}</strong></div>
                <div className="py-2 flex justify-between"><span className="text-slate-500">Counterparties (Prior / New)</span><strong>{enrichment.prior_counterparties_count || 0} prior / {enrichment.new_counterparties_count || 0} new</strong></div>
                <div className="py-2 flex justify-between"><span className="text-slate-500">Currencies Observed</span><strong>{(enrichment.currencies_observed || ['INR']).join(', ')}</strong></div>
              </div>
            </div>
          </div>

          {/* Overview Behavioural Intelligence Snapshot */}
          <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-bold text-slate-900">Customer Behavioural Intelligence Snapshot</h3>
                <p className="text-[11px] text-slate-500">Supporting point-in-time personal baseline &amp; peer shrinkage analysis (contextual intelligence; does not alter 0.35 / 0.25 / 0.40 engine weights)</p>
              </div>
              <button onClick={() => setStudioTab('behaviour')} className="px-3 py-1.5 bg-slate-900 hover:bg-slate-800 text-white rounded-lg font-semibold text-xs">
                Inspect Full Behavioural Profile &rarr;
              </button>
            </div>
            {behav ? (
              <div className="grid grid-cols-2 md:grid-cols-6 gap-2.5">
                {[
                  {
                    title: 'History Maturity',
                    lvl: behav.history_quality?.status,
                    val: `${behav.history_quality?.prior_transaction_count ?? 0} prior txns (${behav.history_quality?.history_span_days ?? 0}d)`,
                    sub: `${behav.history_quality?.evidence_source || 'N/A'} • wt ${(behav.history_quality?.personal_weight ?? 0).toFixed(2)}`,
                  },
                  {
                    title: 'Amount Deviation',
                    lvl: behav.amount_deviation?.level,
                    val: behav.amount_deviation?.observed_value != null ? CURRENCY_FMT(behav.amount_deviation.observed_value) : 'N/A',
                    sub: behav.amount_deviation?.historical_baseline != null ? `Base ${CURRENCY_FMT(behav.amount_deviation.historical_baseline)} (${behav.amount_deviation?.ratio_to_baseline ?? '—'}x)` : 'Baseline insufficient',
                  },
                  {
                    title: 'Frequency / Velocity',
                    lvl: behav.frequency_deviation?.level,
                    val: `${behav.frequency_deviation?.observed_24h_count ?? 0} / 24h • ${behav.frequency_deviation?.observed_7d_count ?? 0} / 7d`,
                    sub: behav.frequency_deviation?.burst_ratio_24h != null ? `24h Burst ${behav.frequency_deviation.burst_ratio_24h}x` : 'Baseline insufficient',
                  },
                  {
                    title: 'Beneficiary & HHI',
                    lvl: behav.beneficiary_novelty?.level,
                    val: behav.beneficiary_novelty?.is_first_time ? 'First-Time Counterparty' : (behav.beneficiary_novelty?.observed_value || 'N/A'),
                    sub: `HHI: ${behav.beneficiary_concentration?.historical_baseline ?? 'N/A'} (${behav.beneficiary_concentration?.unique_beneficiaries ?? 0} unique)`,
                  },
                  {
                    title: 'Geography & Channel',
                    lvl: behav.country_novelty?.level,
                    val: `${behav.country_novelty?.observed_value || 'N/A'} (${behav.country_novelty?.is_new_country ? 'New' : 'Familiar'})`,
                    sub: `Ch: ${behav.channel_novelty?.observed_value || 'N/A'} (${behav.channel_novelty?.is_new_channel ? 'New' : 'Familiar'})`,
                  },
                  {
                    title: 'Behavioural Drift',
                    lvl: behav.drift_signal?.level,
                    val: behav.drift_signal?.level || 'N/A',
                    sub: behav.drift_signal?.amount_shift_ratio != null ? `Amt shift ${behav.drift_signal.amount_shift_ratio}x • Dormancy ${behav.dormancy_change?.observed_value ?? '—'}d` : (behav.dormancy_change?.observed_value != null ? `Gap ${behav.dormancy_change.observed_value}d` : 'Short/long history insufficient'),
                  },
                ].map((c, idx) => (
                  <div key={idx} className="p-2.5 bg-slate-50 border border-slate-200 rounded-lg space-y-1">
                    <div className="flex items-center justify-between gap-1">
                      <span className="text-[10px] font-bold text-slate-600 uppercase">{c.title}</span>
                      <span className={`text-[9px] px-1.5 py-0.5 rounded font-bold border ${BEHAV_LEVEL_BADGE(c.lvl)}`}>{c.lvl || 'N/A'}</span>
                    </div>
                    <div className="font-bold text-slate-900 truncate" title={String(c.val)}>{c.val}</div>
                    <div className="text-[10px] text-slate-500 truncate" title={String(c.sub)}>{c.sub}</div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="p-3 bg-amber-50 border border-amber-200 rounded-lg text-amber-900">
                No backend <code>behavioural_profile</code> was attached to this investigation run (either no settled alert-window transaction was present or historical context was unavailable).
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB B1: DETAILED BEHAVIOURAL INTELLIGENCE */}
      {studioTab === 'behaviour' && (
        <div className="space-y-5 text-xs">
          {!behav ? (
            <div className="bg-amber-50 border border-amber-200 rounded-xl p-5 text-amber-900 space-y-2">
              <div className="font-bold text-sm">Behavioural Profile Unavailable (INSUFFICIENT_DATA)</div>
              <p>The backend did not attach a <code>behavioural_profile</code> for this case. Ensure at least one settled transaction falls inside the investigation window and run a fresh analysis.</p>
            </div>
          ) : (
            <>
              {/* Maturity, Provenance & Limitations Header */}
              <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h3 className="text-sm font-bold text-slate-900">Customer Behavioural Baseline Maturity &amp; Shrinkage Metadata</h3>
                    <div className="text-[11px] text-slate-500 font-mono">
                      Profiler v{behav.profiler_version || 'N/A'} &bull; Target TXN: {behav.target_txn_id || 'N/A'} &bull; As-Of: {behav.as_of_time ? String(behav.as_of_time).slice(0, 19) : 'N/A'}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`px-2.5 py-1 rounded-full font-bold border ${BEHAV_LEVEL_BADGE(behav.history_quality?.status)}`}>
                      Maturity: {behav.history_quality?.status || 'UNKNOWN'}
                    </span>
                    <span className={`px-2.5 py-1 rounded-full font-bold border ${BEHAV_LEVEL_BADGE(behav.history_quality?.evidence_source)}`}>
                      Source: {behav.history_quality?.evidence_source || 'UNKNOWN'}
                    </span>
                    <span className="px-2.5 py-1 rounded-full font-bold bg-slate-100 text-slate-700 border border-slate-200">
                      Confidence: {behav.confidence !== undefined && behav.confidence !== null ? `${(Number(behav.confidence) * 100).toFixed(0)}%` : 'N/A'}
                    </span>
                  </div>
                </div>

                <div className="grid grid-cols-2 md:grid-cols-6 gap-3">
                  <div className="p-2.5 bg-slate-50 rounded-lg border border-slate-200"><div className="text-[10px] text-slate-500">Prior Valid Txns</div><div className="font-bold text-slate-900 text-sm">{behav.history_quality?.prior_transaction_count ?? 0}</div></div>
                  <div className="p-2.5 bg-slate-50 rounded-lg border border-slate-200"><div className="text-[10px] text-slate-500">Prior History Span</div><div className="font-bold text-slate-900 text-sm">{behav.history_quality?.history_span_days ?? 0} days</div></div>
                  <div className="p-2.5 bg-slate-50 rounded-lg border border-slate-200"><div className="text-[10px] text-slate-500">Personal Shrinkage Weight</div><div className="font-bold text-slate-900 text-sm">{behav.history_quality?.personal_weight !== undefined ? Number(behav.history_quality.personal_weight).toFixed(3) : 'N/A'}</div></div>
                  <div className="p-2.5 bg-slate-50 rounded-lg border border-slate-200"><div className="text-[10px] text-slate-500">Peer Cohort</div><div className="font-bold text-slate-900 font-mono">{behav.history_quality?.cohort || isoDet.cohort || 'N/A'}</div></div>
                  <div className="p-2.5 bg-slate-50 rounded-lg border border-slate-200"><div className="text-[10px] text-slate-500">Excluded Non-Settled</div><div className="font-bold text-slate-900 text-sm">{behav.history_quality?.excluded_invalid_or_non_settled ?? 0}</div></div>
                  <div className="p-2.5 bg-slate-50 rounded-lg border border-slate-200"><div className="text-[10px] text-slate-500">ML Maturity Status</div><div className="font-bold text-slate-900">{isoDet.status || 'N/A'}</div></div>
                </div>

                {(behav.history_quality?.status === 'INSUFFICIENT_DATA' || (behav.history_quality?.prior_transaction_count ?? 0) < 5 || (behav.history_quality?.history_span_days ?? 0) < 21) && (
                  <div className="p-3 bg-amber-50 border border-amber-200 rounded-lg text-amber-900">
                    <strong>Cold-Start / Insufficient Personal History Notice:</strong> Only {behav.history_quality?.prior_transaction_count ?? 0} strictly prior settled transaction(s) across {behav.history_quality?.history_span_days ?? 0} day(s) were available before the target transaction (threshold: &ge;5 txns and &ge;21 days). Deviations below use cohort-shrunk or population priors where applicable.
                  </div>
                )}

                {behav.interaction_tags && behav.interaction_tags.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5 pt-1">
                    <span className="text-[11px] font-bold text-slate-600">Compound Interaction Signals:</span>
                    {behav.interaction_tags.map((tag, i) => (
                      <span key={i} className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-800 border border-indigo-200 font-mono text-[11px] font-semibold">{tag}</span>
                    ))}
                  </div>
                )}
              </div>

              {/* 6 Detailed Dimension Cards */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                {/* 1. Amount & Volume Behaviour */}
                <div className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm space-y-2.5">
                  <div className="flex items-center justify-between">
                    <h4 className="font-bold text-sm text-slate-900">1. Transaction Amount &amp; Volume vs Personal Baseline</h4>
                    <span className={`px-2 py-0.5 rounded font-bold border ${BEHAV_LEVEL_BADGE(behav.amount_deviation?.level)}`}>{behav.amount_deviation?.level || 'N/A'}</span>
                  </div>
                  <div className="grid grid-cols-3 gap-2">
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Observed Txn Amount</span><strong>{behav.amount_deviation?.observed_value != null ? CURRENCY_FMT(behav.amount_deviation.observed_value) : 'N/A'}</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Personal Median Baseline</span><strong>{behav.amount_deviation?.historical_baseline != null ? CURRENCY_FMT(behav.amount_deviation.historical_baseline) : 'N/A'}</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Ratio / Robust Z</span><strong>{behav.amount_deviation?.ratio_to_baseline ?? 'N/A'}x / z={behav.amount_deviation?.deviation_magnitude ?? 'N/A'}</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Personal MAD / P95</span><strong>{behav.amount_deviation?.mad_inr != null ? CURRENCY_FMT(behav.amount_deviation.mad_inr) : 'N/A'} / {behav.amount_deviation?.p95_inr != null ? CURRENCY_FMT(behav.amount_deviation.p95_inr) : 'N/A'}</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Typical IQR Range</span><strong>{Array.isArray(behav.amount_deviation?.typical_range_iqr) ? `${CURRENCY_FMT(behav.amount_deviation.typical_range_iqr[0])}–${CURRENCY_FMT(behav.amount_deviation.typical_range_iqr[1])}` : 'N/A'}</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Monthly Volume Deviation</span><strong>{enrichment.deviation_percent !== null && enrichment.deviation_percent !== undefined ? `${enrichment.deviation_percent}%` : 'N/A'}</strong></div>
                  </div>
                  <div className="text-[11px] text-slate-600 bg-slate-50 p-2 rounded border border-slate-100">{behav.amount_deviation?.explanation || 'No explanation recorded.'}</div>
                </div>

                {/* 2. Frequency & Velocity */}
                <div className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm space-y-2.5">
                  <div className="flex items-center justify-between">
                    <h4 className="font-bold text-sm text-slate-900">2. Frequency, Velocity &amp; Inter-Transaction Spacing</h4>
                    <span className={`px-2 py-0.5 rounded font-bold border ${BEHAV_LEVEL_BADGE(behav.frequency_deviation?.level)}`}>{behav.frequency_deviation?.level || 'N/A'}</span>
                  </div>
                  <div className="grid grid-cols-3 gap-2">
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">24h Txn Count</span><strong>{behav.frequency_deviation?.observed_24h_count ?? 'N/A'}</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">7d Txn Count</span><strong>{behav.frequency_deviation?.observed_7d_count ?? 'N/A'}</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Baseline Daily Rate</span><strong>{behav.frequency_deviation?.baseline_daily_rate ?? behav.frequency_deviation?.historical_baseline ?? 'N/A'} / day</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">24h Burst Ratio</span><strong>{behav.frequency_deviation?.burst_ratio_24h != null ? `${behav.frequency_deviation.burst_ratio_24h}x` : 'N/A'}</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">7d Burst Ratio</span><strong>{behav.frequency_deviation?.burst_ratio_7d != null ? `${behav.frequency_deviation.burst_ratio_7d}x` : 'N/A'}</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Median Gap (&plusmn;MAD)</span><strong>{behav.frequency_deviation?.inter_transaction_interval_median_hours != null ? `${behav.frequency_deviation.inter_transaction_interval_median_hours}h (±${behav.frequency_deviation.inter_transaction_interval_mad_hours ?? 0}h)` : 'N/A'}</strong></div>
                  </div>
                  <div className="text-[11px] text-slate-600 bg-slate-50 p-2 rounded border border-slate-100">{behav.frequency_deviation?.explanation || 'No explanation recorded.'}</div>
                </div>

                {/* 3. Beneficiary Familiarity & HHI */}
                <div className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm space-y-2.5">
                  <div className="flex items-center justify-between">
                    <h4 className="font-bold text-sm text-slate-900">3. Beneficiary Familiarity &amp; Concentration (HHI)</h4>
                    <span className={`px-2 py-0.5 rounded font-bold border ${BEHAV_LEVEL_BADGE(behav.beneficiary_novelty?.level)}`}>{behav.beneficiary_novelty?.level || 'N/A'}</span>
                  </div>
                  <div className="grid grid-cols-3 gap-2">
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Target Counterparty</span><strong className="font-mono break-all">{behav.beneficiary_novelty?.observed_value || 'N/A'}</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Counterparty Status</span><strong>{behav.beneficiary_novelty?.is_first_time === true ? 'NEW (First-Time)' : (behav.beneficiary_novelty?.is_first_time === false ? 'FAMILIAR' : 'N/A')}</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Prior Frequency / Share</span><strong>{behav.beneficiary_novelty?.prior_frequency ?? 0} ({behav.beneficiary_novelty?.prior_share != null ? `${(behav.beneficiary_novelty.prior_share * 100).toFixed(1)}%` : '0%'})</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Historical HHI Index</span><strong>{behav.beneficiary_concentration?.historical_baseline ?? 'N/A'}</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Current Top Share (HHI)</span><strong>{behav.beneficiary_concentration?.observed_value ?? 'N/A'}</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Unique Beneficiaries</span><strong>{behav.beneficiary_concentration?.unique_beneficiaries ?? 'N/A'}</strong></div>
                  </div>
                  <div className="text-[11px] text-slate-600 bg-slate-50 p-2 rounded border border-slate-100">{behav.beneficiary_novelty?.explanation || ''} {behav.beneficiary_concentration?.explanation || ''}</div>
                </div>

                {/* 4. Geographic & Channel Novelty */}
                <div className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm space-y-2.5">
                  <div className="flex items-center justify-between">
                    <h4 className="font-bold text-sm text-slate-900">4. Geography, Corridor &amp; Channel Novelty</h4>
                    <span className={`px-2 py-0.5 rounded font-bold border ${BEHAV_LEVEL_BADGE(behav.country_novelty?.level)}`}>{behav.country_novelty?.level || 'N/A'}</span>
                  </div>
                  <div className="grid grid-cols-3 gap-2">
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Corridor Country</span><strong>{behav.country_novelty?.observed_value || 'N/A'} ({behav.country_novelty?.direction || 'N/A'})</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">New Country / Cross-Border</span><strong>{behav.country_novelty?.is_new_country ? 'YES' : 'NO'} / {behav.country_novelty?.is_cross_border ? 'YES' : 'NO'}</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Personal Cross-Border Rate</span><strong>{behav.country_novelty?.personal_cross_border_rate != null ? `${(behav.country_novelty.personal_cross_border_rate * 100).toFixed(1)}%` : 'N/A'}</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Observed Channel</span><strong>{behav.channel_novelty?.observed_value || 'N/A'} ({behav.channel_novelty?.is_new_channel ? 'NEW' : 'FAMILIAR'})</strong></div>
                    <div className="p-2 bg-slate-50 rounded border col-span-2"><span className="text-[10px] text-slate-500 block">Historical Top Countries</span><strong className="font-mono text-[11px]">{behav.country_novelty?.historical_baseline ? JSON.stringify(behav.country_novelty.historical_baseline) : 'N/A'}</strong></div>
                  </div>
                  <div className="text-[11px] text-slate-600 bg-slate-50 p-2 rounded border border-slate-100">{behav.country_novelty?.explanation || ''} {behav.channel_novelty?.explanation || ''}</div>
                </div>

                {/* 5. Temporal Timing & Dormancy */}
                <div className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm space-y-2.5">
                  <div className="flex items-center justify-between">
                    <h4 className="font-bold text-sm text-slate-900">5. Circular Timing &amp; Dormancy Reactivation</h4>
                    <span className={`px-2 py-0.5 rounded font-bold border ${BEHAV_LEVEL_BADGE(behav.dormancy_change?.level === 'NONE' ? behav.temporal_deviation?.level : behav.dormancy_change?.level)}`}>{behav.dormancy_change?.level !== 'NONE' && behav.dormancy_change?.level ? `DORM: ${behav.dormancy_change.level}` : (behav.temporal_deviation?.level || 'N/A')}</span>
                  </div>
                  <div className="grid grid-cols-3 gap-2">
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Observed Hour (UTC)</span><strong>{behav.temporal_deviation?.observed_value != null ? `${behav.temporal_deviation.observed_value}:00` : 'N/A'}</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Typical Mean Hour</span><strong>{behav.temporal_deviation?.historical_baseline != null ? `${Number(behav.temporal_deviation.historical_baseline).toFixed(1)}h` : 'N/A'}</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Hour Diff / R Conc.</span><strong>{behav.temporal_deviation?.hour_difference != null ? `${behav.temporal_deviation.hour_difference}h` : 'N/A'} (R={behav.temporal_deviation?.circular_concentration_R ?? 'N/A'})</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Inactivity Gap Before Txn</span><strong>{behav.dormancy_change?.observed_value != null ? `${behav.dormancy_change.observed_value} days` : 'N/A'}</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Dormancy Threshold</span><strong>{behav.dormancy_change?.historical_baseline ?? 45} days</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Prior 7d Burst Count</span><strong>{behav.dormancy_change?.recent_7d_prior_count ?? 'N/A'}</strong></div>
                  </div>
                  <div className="text-[11px] text-slate-600 bg-slate-50 p-2 rounded border border-slate-100">{behav.temporal_deviation?.explanation || ''} {behav.dormancy_change?.explanation || ''}</div>
                </div>

                {/* 6. Short-Term vs Long-Term Drift */}
                <div className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm space-y-2.5">
                  <div className="flex items-center justify-between">
                    <h4 className="font-bold text-sm text-slate-900">6. Short-Term vs Long-Term Behavioural Drift</h4>
                    <span className={`px-2 py-0.5 rounded font-bold border ${BEHAV_LEVEL_BADGE(behav.drift_signal?.level)}`}>{behav.drift_signal?.level || 'N/A'}</span>
                  </div>
                  <div className="grid grid-cols-3 gap-2">
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Amount Shift Ratio</span><strong>{behav.drift_signal?.amount_shift_ratio != null ? `${behav.drift_signal.amount_shift_ratio}x` : 'N/A'}</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Frequency Shift Ratio</span><strong>{behav.drift_signal?.frequency_shift_ratio != null ? `${behav.drift_signal.frequency_shift_ratio}x` : 'N/A'}</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Beneficiary HHI Shift</span><strong>{behav.drift_signal?.beneficiary_hhi_shift ?? 'N/A'}</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Beneficiary TVD</span><strong>{behav.drift_signal?.beneficiary_tvd ?? 'N/A'}</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Country TVD</span><strong>{behav.drift_signal?.country_tvd ?? 'N/A'}</strong></div>
                    <div className="p-2 bg-slate-50 rounded border"><span className="text-[10px] text-slate-500 block">Channel TVD</span><strong>{behav.drift_signal?.channel_tvd ?? 'N/A'}</strong></div>
                  </div>
                  <div className="text-[11px] text-slate-600 bg-slate-50 p-2 rounded border border-slate-100">{behav.drift_signal?.explanation || 'No sustained drift explanation.'}</div>
                </div>
              </div>

              {/* Peer-Group Comparison & Drivers */}
              <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-3">
                <h4 className="font-bold text-sm text-slate-900">Peer-Group Shrinkage &amp; Isolation Forest Driver Attribution</h4>
                {peerDrivers.length > 0 ? (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left border-collapse text-[11px]">
                      <thead><tr className="bg-slate-100"><th className="p-2">Feature</th><th className="p-2">Observed</th><th className="p-2">Peer Median</th><th className="p-2">Robust Z-Score</th><th className="p-2">Explanation</th></tr></thead>
                      <tbody>
                        {peerDrivers.map((d, i) => (
                          <tr key={i} className="border-t border-slate-200">
                            <td className="p-2 font-mono font-bold text-slate-800">{d.feature || d.name || 'feature'}</td>
                            <td className="p-2">{d.observed !== undefined ? String(d.observed) : (d.value !== undefined ? String(d.value) : 'N/A')}</td>
                            <td className="p-2">{d.peer_median !== undefined ? String(d.peer_median) : 'N/A'}</td>
                            <td className="p-2 font-bold text-blue-700">{d.z_score !== undefined ? Number(d.z_score).toFixed(2) : (d.score !== undefined ? Number(d.score).toFixed(2) : 'N/A')}</td>
                            <td className="p-2 text-slate-600">{d.explanation || d.reason || ''}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="p-3 bg-slate-50 border border-slate-200 rounded text-slate-600">
                    No elevated peer-group divergence drivers recorded for this run (Isolation Forest score: {typeof isoDet.normalized_score === 'number' ? isoDet.normalized_score.toFixed(3) : 'N/A'}, status: {isoDet.status || 'N/A'}).
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      )}

      {/* TAB B/C/H: CUSTOMER, KYC, ACCOUNTS & FIFO FLOW MATCHING */}
      {studioTab === 'kyc' && (
        <div className="space-y-5 text-xs">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-3">
              <h3 className="text-sm font-bold text-slate-900">Customer &amp; KYC Profile (Masked References)</h3>
              {kyc ? (
                <div className="grid grid-cols-2 gap-2.5">
                  <div className="p-2.5 bg-slate-50 rounded border border-slate-200"><span className="text-[10px] text-slate-400 block">Verification Status</span><strong>{kyc.verification_status}</strong></div>
                  <div className="p-2.5 bg-slate-50 rounded border border-slate-200"><span className="text-[10px] text-slate-400 block">Address Verification</span><strong>{kyc.address_verification_status}</strong></div>
                  <div className="p-2.5 bg-slate-50 rounded border border-slate-200"><span className="text-[10px] text-slate-400 block">Document Reference</span><strong className="font-mono">{kyc.identity_document_type}: {kyc.identity_document_reference}</strong></div>
                  <div className="p-2.5 bg-slate-50 rounded border border-slate-200"><span className="text-[10px] text-slate-400 block">Source of Funds</span><strong>{kyc.source_of_funds || 'N/A'}</strong></div>
                  <div className="p-2.5 bg-slate-50 rounded border border-slate-200 col-span-2"><span className="text-[10px] text-slate-400 block">Risk Assessment</span><strong>{kyc.risk_assessment || 'N/A'}</strong></div>
                </div>
              ) : (
                <div className="p-3 bg-amber-50 border border-amber-200 rounded text-amber-800">No KYC verification record available in PostgreSQL.</div>
              )}
            </div>

            <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-3">
              <h3 className="text-sm font-bold text-slate-900">Linked Accounts &amp; Ownership ({accounts.length})</h3>
              <div className="space-y-2 max-h-60 overflow-y-auto">
                {accounts.map(a => (
                  <div key={a.account_id} className="p-3 bg-slate-50 rounded-lg border border-slate-200 flex items-center justify-between">
                    <div>
                      <div className="font-mono font-bold text-blue-700">{a.account_id}</div>
                      <div className="text-[11px] text-slate-500">{a.account_type} &bull; {a.currency} &bull; {a.country} &bull; {a.ownership_role || 'PRIMARY_HOLDER'}</div>
                    </div>
                    <span className={`px-2 py-0.5 rounded text-[10px] font-semibold border ${STATUS_BADGE_CLASS(a.account_status || 'ACTIVE')}`}>
                      {a.account_status || 'ACTIVE'}{a.is_joint ? ' (JOINT)' : ''}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Financial Flow Matching Section */}
          <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-3">
            <h3 className="text-sm font-bold text-slate-900">Account-Level Financial Flow Matching (Non-Double-Counting FIFO)</h3>
            <p className="text-[11px] text-slate-600 bg-blue-50 p-3 rounded-lg border border-blue-100">
              <strong>Methodology:</strong> {flowMatching.methodology || 'Chronological capacity-bounded FIFO matching per currency.'}
            </p>
            {(flowMatching.account_summaries || []).length > 0 ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead className="bg-slate-50 text-[10px] uppercase text-slate-500 border-b border-slate-200">
                    <tr>
                      <th className="p-2.5">Account (Curr)</th>
                      <th className="p-2.5">Total Inflow</th>
                      <th className="p-2.5">Total Outflow</th>
                      <th className="p-2.5">Direct Linked</th>
                      <th className="p-2.5">Inferred FIFO</th>
                      <th className="p-2.5">Unmatched In</th>
                      <th className="p-2.5">Unmatched Out</th>
                      <th className="p-2.5">Retained</th>
                      <th className="p-2.5">Pass-Through %</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 font-mono text-[11px]">
                    {flowMatching.account_summaries.map((s, idx) => (
                      <tr key={idx} className="hover:bg-slate-50">
                        <td className="p-2.5 font-bold text-blue-700">{s.account_id} ({s.currency})</td>
                        <td className="p-2.5">{CURRENCY_FMT(s.total_inflow, s.currency)}</td>
                        <td className="p-2.5">{CURRENCY_FMT(s.total_outflow, s.currency)}</td>
                        <td className="p-2.5 text-emerald-700">{CURRENCY_FMT(s.directly_linked_amount, s.currency)}</td>
                        <td className="p-2.5 text-amber-700">{CURRENCY_FMT(s.inferred_matched_amount, s.currency)}</td>
                        <td className="p-2.5">{CURRENCY_FMT(s.unmatched_inflow_amount, s.currency)}</td>
                        <td className="p-2.5">{CURRENCY_FMT(s.unmatched_outflow_amount, s.currency)}</td>
                        <td className="p-2.5">{CURRENCY_FMT(s.retained_amount, s.currency)}</td>
                        <td className="p-2.5 font-bold">{(Number(s.pass_through_ratio || 0) * 100).toFixed(1)}%</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="text-slate-500">No flow matching summaries computed for this investigation.</div>
            )}
          </div>
        </div>
      )}

      {/* TAB D/G: INTERACTIVE CYTOSCAPE.JS GRAPH */}
      {studioTab === 'graph' && (
        <CytoscapeTransactionGraph
          graphData={graphData}
          accounts={accounts}
          focusAccountIds={accounts.map(a => a.account_id)}
        />
      )}

      {/* TAB E/F/I: DETECTOR FINDINGS & CHRONOLOGICAL TIMELINE */}
      {studioTab === 'findings' && (
        <div className="space-y-5 text-xs">
          <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-3">
            <h3 className="text-sm font-bold text-slate-900">Independent Detector Findings ({findings.length})</h3>
            {findings.length === 0 ? (
              <p className="text-slate-500">No suspicious typology or anomaly findings triggered.</p>
            ) : (
              <div className="space-y-3">
                {findings.map((f, idx) => (
                  <div key={idx} className="p-3.5 bg-slate-50 rounded-lg border border-slate-200 space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center space-x-2">
                        <span className="font-mono font-bold text-slate-900">{f.finding_code}</span>
                        <span className="text-slate-600 font-semibold">{f.typology}</span>
                        <span className="text-[10px] px-2 py-0.5 rounded bg-blue-50 text-blue-700 border border-blue-200">{f.detector_id}</span>
                      </div>
                      <div className="flex items-center space-x-2">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${RISK_BADGE_CLASS(f.severity)}`}>{f.severity}</span>
                        <span className="font-mono font-bold text-slate-800">Score: {Number(f.score || 0).toFixed(2)}</span>
                      </div>
                    </div>
                    <p className="text-slate-700">{f.reason}</p>
                    {f.graph_path && f.graph_path.length > 0 && (
                      <div className="text-[11px] font-mono bg-white p-2 rounded border border-slate-200">
                        Path: {f.graph_path.join(' -> ')}
                      </div>
                    )}
                    {f.evidence_txns && f.evidence_txns.length > 0 && (
                      <div className="flex flex-wrap gap-1.5 items-center">
                        <span className="text-[10px] font-semibold text-slate-500 uppercase">Evidence TXNs:</span>
                        {f.evidence_txns.map(tid => (
                          <button
                            key={tid}
                            onClick={() => setSelectedTxnId(tid)}
                            className={`px-2 py-0.5 rounded font-mono text-[10px] border transition ${
                              selectedTxnId === tid ? 'bg-blue-600 text-white border-blue-600' : 'bg-white text-blue-700 border-blue-200 hover:bg-blue-50'
                            }`}
                          >
                            {tid}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Chronological Timeline */}
          <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-slate-900">Chronological Transaction Timeline ({transactions.length})</h3>
              {selectedTxnId && (
                <button onClick={() => setSelectedTxnId('')} className="text-[11px] text-blue-600 underline">Clear highlight ({selectedTxnId})</button>
              )}
            </div>
            <div className="overflow-x-auto max-h-96 overflow-y-auto border border-slate-200 rounded-lg">
              <table className="w-full text-left border-collapse">
                <thead className="bg-slate-50 text-[10px] uppercase text-slate-500 sticky top-0 border-b border-slate-200">
                  <tr>
                    <th className="p-2.5">TXN ID</th>
                    <th className="p-2.5">Timestamp</th>
                    <th className="p-2.5">Direction / Type</th>
                    <th className="p-2.5">Account</th>
                    <th className="p-2.5">Counterparty / Dest</th>
                    <th className="p-2.5">Amount</th>
                    <th className="p-2.5">Corridor</th>
                    <th className="p-2.5">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 text-[11px]">
                  {transactions.map(t => (
                    <tr key={t.txn_id} className={selectedTxnId === t.txn_id ? 'bg-blue-50 ring-1 ring-blue-400' : 'hover:bg-slate-50'}>
                      <td className="p-2.5 font-mono font-semibold text-blue-700">{t.txn_id}</td>
                      <td className="p-2.5 font-mono text-slate-600">{t.timestamp || 'MISSING'}</td>
                      <td className="p-2.5">{t.transaction_type || t.txn_type}</td>
                      <td className="p-2.5 font-mono">{t.from_account_id || t.account_id}</td>
                      <td className="p-2.5 font-mono">{t.to_account_id || t.counterparty || 'MISSING'}</td>
                      <td className="p-2.5 font-mono font-bold">{CURRENCY_FMT(t.amount, t.currency)} ({t.currency || 'INR'})</td>
                      <td className="p-2.5">{t.origin_country || '?'} &rarr; {t.destination_country || t.country || '?'}</td>
                      <td className="p-2.5"><span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold border ${STATUS_BADGE_CLASS(t.status)}`}>{t.status || 'SETTLED'}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB L/M: SAR NARRATIVE, ANALYST REVIEW & AUDIT TRAIL */}
      {studioTab === 'sar' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 text-xs">
          <div className="lg:col-span-7 bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-4">
            <div className="flex items-center justify-between border-b border-slate-200 pb-3">
              <div>
                <h3 className="text-sm font-bold text-slate-900">SAR Narrative &amp; Supporting Evidence</h3>
                <p className="text-[11px] text-slate-500">Verified facts separated from inferred flows; human sign-off required before filing.</p>
              </div>
              {fullData.prompt_payload && Object.keys(fullData.prompt_payload).length > 0 && (
                <button onClick={handleReplay} disabled={replaying} className="px-3 py-1 bg-slate-100 hover:bg-slate-200 border border-slate-300 rounded font-semibold">
                  {replaying ? 'Replaying...' : 'Replay Determinism'}
                </button>
              )}
            </div>
            <div className="bg-slate-50 p-4 rounded-lg border border-slate-200 whitespace-pre-wrap leading-relaxed text-slate-800 max-h-[420px] overflow-y-auto">
              {narrative || 'No SAR narrative generated (policy did not require SAR drafting or generation failed).'}
            </div>
            {replayResult && (
              <div className="p-3 bg-blue-50 border border-blue-200 rounded-lg text-[11px]">
                <strong>Replay Result:</strong> replayed={String(replayResult.replayed)} &bull; matches_original={String(replayResult.replay_matches_original)}
              </div>
            )}
          </div>

          <div className="lg:col-span-5 space-y-4">
            <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-3">
              <h3 className="text-sm font-bold text-slate-900">Compliance Analyst Review</h3>
              <textarea
                rows="3"
                value={reviewComment}
                onChange={e => setReviewComment(e.target.value)}
                placeholder="Enter verification notes (minimum 10 characters)..."
                className="w-full border border-slate-300 rounded-lg p-2.5 text-xs focus:outline-none focus:ring-2 focus:ring-blue-500"
              />
              {alertNotice && <div className="p-2.5 bg-blue-50 border border-blue-200 rounded text-blue-800 font-medium">{alertNotice}</div>}
              <div className="flex space-x-2">
                <button onClick={() => handleDecision('APPROVE')} disabled={isSubmitting} className="flex-1 py-2 bg-emerald-600 hover:bg-emerald-700 text-white rounded-lg font-bold disabled:opacity-50">
                  Approve SAR
                </button>
                <button onClick={() => handleDecision('REJECT')} disabled={isSubmitting} className="flex-1 py-2 bg-rose-600 hover:bg-rose-700 text-white rounded-lg font-bold disabled:opacity-50">
                  Reject / Escalate
                </button>
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-2">
              <h3 className="text-sm font-bold text-slate-900">Case Audit Trail ({(fullData.audit_events || []).length})</h3>
              <div className="max-h-56 overflow-y-auto divide-y divide-slate-100">
                {(fullData.audit_events || []).map((ev, i) => (
                  <div key={i} className="py-2">
                    <div className="font-mono font-bold text-slate-800">{ev.event_type}</div>
                    <div className="text-[10px] text-slate-400">{ev.created_at}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

// ─────────────────────────────────────────────────────────────
// EXAMINER DEMONSTRATION LAB (PHASE 11)
// ─────────────────────────────────────────────────────────────
function DemoLabView({ token, onOpenInvestigation }) {
  const [scenarios, setScenarios] = useState([]);
  const [filterPolarity, setFilterPolarity] = useState('ALL');
  const [runningId, setRunningId] = useState('');
  const [lastResult, setLastResult] = useState(null);
  const [resetMsg, setResetMsg] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  useEffect(() => {
    fetch(`${API_BASE}/demo/scenarios`, { headers: { Authorization: `Bearer ${token}` } })
      .then(r => r.ok ? r.json() : [])
      .then(setScenarios)
      .catch(e => setErrorMsg(e.message));
  }, [token]);

  const handleRunScenario = async (scId) => {
    setRunningId(scId);
    setErrorMsg('');
    setResetMsg('');
    try {
      const res = await fetch(`${API_BASE}/demo/scenarios/${encodeURIComponent(scId)}/run`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ run_investigation: true, lookback_days: 365 }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.detail || `Scenario run failed (${res.status})`);
      }
      const data = await res.json();
      setLastResult(data);
    } catch (e) {
      setErrorMsg(e.message);
    } finally {
      setRunningId('');
    }
  };

  const handleResetDemo = async () => {
    setErrorMsg('');
    try {
      const res = await fetch(`${API_BASE}/demo/reset`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({}),
      });
      const data = await res.json();
      setLastResult(null);
      setResetMsg(`Cleaned isolated demo data: ${JSON.stringify(data.deleted)}`);
    } catch (e) {
      setErrorMsg(e.message);
    }
  };

  const visible = scenarios.filter(s => filterPolarity === 'ALL' || s.polarity === filterPolarity);

  return (
    <div className="space-y-6">
      <div className="bg-white border border-slate-200 rounded-xl p-6 shadow-sm flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center space-x-2">
            <h2 className="text-lg font-bold text-slate-900">Examiner Demonstration Lab (27 Live Scenarios)</h2>
            <span className="text-[11px] px-2.5 py-0.5 rounded-full bg-purple-100 text-purple-800 font-bold border border-purple-200">
              End-to-End Real Backend Execution
            </span>
          </div>
          <p className="text-xs text-slate-500 mt-1">
            Each scenario provisions isolated <span className="font-mono font-bold">DEMO DATA</span> records in PostgreSQL and executes the exact same production detectors, NetworkX graph, FIFO flow matcher, and hybrid scorer.
          </p>
        </div>
        <div className="flex items-center space-x-2">
          <select value={filterPolarity} onChange={e => setFilterPolarity(e.target.value)} className="border border-slate-300 rounded-lg px-3 py-1.5 text-xs bg-white">
            <option value="ALL">All 27 Scenarios</option>
            <option value="POSITIVE">14 Positive AML Scenarios</option>
            <option value="NEGATIVE">13 Negative / Edge Controls</option>
          </select>
          <button onClick={handleResetDemo} className="px-3.5 py-1.5 bg-rose-50 hover:bg-rose-100 text-rose-700 border border-rose-200 rounded-lg text-xs font-bold">
            Reset Demo Data Only
          </button>
        </div>
      </div>

      {resetMsg && <div className="p-3 bg-emerald-50 border border-emerald-200 rounded-xl text-xs text-emerald-800 font-semibold">{resetMsg}</div>}
      {errorMsg && <div className="p-3 bg-red-50 border border-red-200 rounded-xl text-xs text-red-700">{errorMsg}</div>}

      {lastResult && lastResult.investigation && (
        <div className="bg-white border-2 border-blue-500 rounded-xl p-5 shadow-sm space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <span className="text-[10px] px-2 py-0.5 rounded bg-purple-100 text-purple-800 font-bold mr-2">DEMO DATA</span>
              <strong className="text-sm text-slate-900">{lastResult.scenario.title}</strong>
            </div>
            <button
              onClick={() => onOpenInvestigation(lastResult.investigation)}
              className="px-4 py-1.5 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-bold"
            >
              Open Full Investigation &amp; Cytoscape Graph &rarr;
            </button>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <div className="p-2.5 bg-slate-50 rounded border border-slate-200">
              <span className="text-[10px] text-slate-400 block">Composite Score</span>
              <strong className="text-base">{Number(lastResult.investigation.risk_score || 0).toFixed(3)} ({lastResult.investigation.risk_level})</strong>
            </div>
            <div className="p-2.5 bg-slate-50 rounded border border-slate-200">
              <span className="text-[10px] text-slate-400 block">Policy Action</span>
              <strong>{lastResult.investigation.latest_analysis_run?.policy_action || lastResult.investigation.status}</strong>
            </div>
            <div className="p-2.5 bg-slate-50 rounded border border-slate-200">
              <span className="text-[10px] text-slate-400 block">Expected Typologies</span>
              <strong className="font-mono">{(lastResult.scenario.expected_typologies || []).join(', ') || 'NONE'}</strong>
            </div>
            <div className="p-2.5 bg-slate-50 rounded border border-slate-200">
              <span className="text-[10px] text-slate-400 block">Actual Findings</span>
              <strong className="font-mono text-blue-700">
                {[...new Set((lastResult.investigation.latest_analysis_run?.findings || []).map(f => f.finding_code))].join(', ') || 'NONE'}
              </strong>
            </div>
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {visible.map(sc => (
          <div key={sc.scenario_id} className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm flex flex-col justify-between space-y-3">
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className={`text-[10px] px-2 py-0.5 rounded-full font-bold ${
                  sc.polarity === 'POSITIVE' ? 'bg-red-100 text-red-800' : 'bg-emerald-100 text-emerald-800'
                }`}>
                  {sc.polarity}
                </span>
                <span className="text-[10px] font-mono text-slate-400">{sc.scenario_id}</span>
              </div>
              <h3 className="text-xs font-bold text-slate-900">{sc.title}</h3>
              <p className="text-[11px] text-slate-600 leading-relaxed">{sc.description}</p>
              <div className="text-[10px] text-slate-500">
                Expected: <span className="font-mono font-semibold">{sc.expected_typologies.length > 0 ? sc.expected_typologies.join(', ') : 'BENIGN / NO_AML_FINDING'}</span>
              </div>
            </div>
            <button
              onClick={() => handleRunScenario(sc.scenario_id)}
              disabled={runningId === sc.scenario_id}
              className="w-full py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-bold transition disabled:opacity-50"
            >
              {runningId === sc.scenario_id ? 'Provisioning & Analyzing...' : 'Run Live Scenario'}
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}

// ─────────────────────────────────────────────────────────────
// EXPECTED VS. ACTUAL SCENARIO EVALUATION DASHBOARD (PHASE 12)
// ─────────────────────────────────────────────────────────────
function EvaluationDashboardView({ token }) {
  const [evalReport, setEvalReport] = useState(null);
  const [running, setRunning] = useState(false);
  const [inspected, setInspected] = useState(null);
  const [errorMsg, setErrorMsg] = useState('');

  const runEvaluation = async () => {
    setRunning(true);
    setErrorMsg('');
    try {
      const res = await fetch(`${API_BASE}/demo/evaluate`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) throw new Error(`Evaluation failed (${res.status})`);
      setEvalReport(await res.json());
    } catch (e) {
      setErrorMsg(e.message);
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="bg-white border border-slate-200 rounded-xl p-6 shadow-sm flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-bold text-slate-900">Expected vs. Actual Scenario Evaluation Dashboard</h2>
          <p className="text-xs text-slate-500 mt-1">
            Runs all 27 positive and negative scenarios through the real PostgreSQL + MultiDetectorService engine and computes honest precision, recall, F1, specificity, FPR, and confusion matrix.
          </p>
        </div>
        <button onClick={runEvaluation} disabled={running} className="px-5 py-2.5 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-bold shadow-sm disabled:opacity-50">
          {running ? 'Running All 27 Scenarios...' : 'Run Full 27-Scenario Evaluation'}
        </button>
      </div>

      {errorMsg && <div className="p-3 bg-red-50 border border-red-200 rounded-xl text-xs text-red-700">{errorMsg}</div>}

      {evalReport && (
        <div className="space-y-5">
          {/* Metrics + Confusion Matrix */}
          <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 gap-3 text-center">
            {[
              { label: 'Precision', val: `${(evalReport.metrics.precision * 100).toFixed(1)}%` },
              { label: 'Recall (TPR)', val: `${(evalReport.metrics.recall * 100).toFixed(1)}%` },
              { label: 'F1-Score', val: `${(evalReport.metrics.f1_score * 100).toFixed(1)}%` },
              { label: 'Specificity (TNR)', val: `${(evalReport.metrics.specificity * 100).toFixed(1)}%` },
              { label: 'False Positive Rate', val: `${(evalReport.metrics.false_positive_rate * 100).toFixed(1)}%` },
              { label: 'Confusion Matrix', val: `TP:${evalReport.confusion_matrix.TP} FP:${evalReport.confusion_matrix.FP} TN:${evalReport.confusion_matrix.TN} FN:${evalReport.confusion_matrix.FN}` },
            ].map((m, i) => (
              <div key={i} className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm">
                <div className="text-[10px] font-bold text-slate-500 uppercase">{m.label}</div>
                <div className="text-base font-black text-slate-900 mt-1">{m.val}</div>
              </div>
            ))}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className={`${inspected ? 'lg:col-span-7' : 'lg:col-span-12'} bg-white border border-slate-200 rounded-xl shadow-sm overflow-hidden`}>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-50 text-[10px] uppercase text-slate-500 border-b border-slate-200">
                    <tr>
                      <th className="p-3">Scenario</th>
                      <th className="p-3">Expected</th>
                      <th className="p-3">Detected Findings</th>
                      <th className="p-3">Score</th>
                      <th className="p-3">Outcome</th>
                      <th className="p-3 text-right">Inspect</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {evalReport.scenarios.map(s => (
                      <tr key={s.scenario_id} className={`hover:bg-slate-50 ${inspected?.scenario_id === s.scenario_id ? 'bg-blue-50' : ''}`}>
                        <td className="p-3">
                          <div className="font-bold text-slate-900">{s.title}</div>
                          <div className="text-[10px] font-mono text-slate-400">{s.scenario_id}</div>
                        </td>
                        <td className="p-3 font-mono text-[11px]">{s.expected_typologies.join(', ') || 'BENIGN'}</td>
                        <td className="p-3 font-mono text-[11px] text-blue-700">{s.detected_finding_codes.join(', ') || 'NONE'}</td>
                        <td className="p-3 font-mono font-bold">{Number(s.composite_score || 0).toFixed(2)}</td>
                        <td className="p-3">
                          <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                            s.outcome === 'TP' || s.outcome === 'TN' ? 'bg-emerald-100 text-emerald-800' : 'bg-rose-100 text-rose-800'
                          }`}>
                            {s.outcome}
                          </span>
                        </td>
                        <td className="p-3 text-right">
                          <button onClick={() => setInspected(s)} className="px-2.5 py-1 border border-slate-300 rounded hover:bg-slate-100 text-[11px] font-semibold">
                            Inspect
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {inspected && (
              <div className="lg:col-span-5 bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-3 text-xs">
                <div className="flex items-center justify-between border-b border-slate-200 pb-2">
                  <div className="font-bold text-slate-900">{inspected.title}</div>
                  <button onClick={() => setInspected(null)} className="text-slate-400 hover:text-slate-700 font-bold">✕</button>
                </div>
                <div><strong>Outcome:</strong> {inspected.outcome} &bull; <strong>Policy:</strong> {inspected.policy_action} &bull; <strong>Status:</strong> {inspected.status}</div>
                {inspected.warnings && inspected.warnings.length > 0 && (
                  <div className="p-2.5 bg-amber-50 border border-amber-200 rounded text-amber-900">
                    <strong>Warnings:</strong> {inspected.warnings.join('; ')}
                  </div>
                )}
                <div className="space-y-2 max-h-96 overflow-y-auto">
                  <div className="font-bold text-slate-700">Detector Findings &amp; Explanations ({(inspected.findings || []).length})</div>
                  {(inspected.findings || []).length === 0 ? (
                    <div className="text-slate-500">Zero findings emitted.</div>
                  ) : (
                    inspected.findings.map((f, idx) => (
                      <div key={idx} className="p-2.5 bg-slate-50 rounded border border-slate-200 space-y-1">
                        <div className="font-mono font-bold text-slate-900">{f.finding_code} ({f.detector_id}) — Score {f.score}</div>
                        <div className="text-slate-700">{f.reason}</div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

// ─────────────────────────────────────────────────────────────
// DATA SCIENCE LAB & AUDIT LEDGER (PRESERVED)
// ─────────────────────────────────────────────────────────────
function DataScienceLab({ token }) {
  const [dsData, setDsData] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetch(`${API_BASE}/analytics/data-science`, { headers: { Authorization: `Bearer ${token}` } })
      .then(r => r.ok ? r.json() : null)
      .then(setDsData)
      .finally(() => setLoading(false));
  }, [token]);

  if (loading) return <div className="p-8 text-center text-xs text-slate-500">Loading statistical workbench from PostgreSQL...</div>;
  if (!dsData) return <div className="p-8 text-center text-xs text-rose-600">Could not load Data Science Workbench.</div>;

  const u1 = dsData.unit_1_inference;
  const u2 = dsData.unit_2_descriptive;
  const u5 = dsData.unit_5_eda_evaluation;
  const u6 = dsData.unit_6_regression;

  return (
    <div className="space-y-5 text-xs">
      <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm">
        <h2 className="text-base font-bold text-slate-900">Data Science &amp; Statistical Analytics Workbench</h2>
        <p className="text-slate-500 mt-0.5">Live PostgreSQL inference: N={u1.population_size} transactions, PCA variance retained={dsData.unit_4_pca?.total_variance_explained_pct}%</p>
      </div>
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <div className="bg-white p-4 rounded-xl border border-slate-200"><div className="text-slate-500">Mean Amount</div><div className="text-lg font-bold">{CURRENCY_FMT(u2.central_tendency.mean)}</div></div>
        <div className="bg-white p-4 rounded-xl border border-slate-200"><div className="text-slate-500">Median Amount</div><div className="text-lg font-bold">{CURRENCY_FMT(u2.central_tendency.median)}</div></div>
        <div className="bg-white p-4 rounded-xl border border-slate-200"><div className="text-slate-500">Z-Statistic (Cross-Border)</div><div className="text-lg font-bold">{u1.z_statistic}</div></div>
        <div className="bg-white p-4 rounded-xl border border-slate-200"><div className="text-slate-500">OLS Regression R&sup2;</div><div className="text-lg font-bold">{u6.r2_score}</div></div>
      </div>
      <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm">
        <h3 className="font-bold text-slate-900 mb-2">Jurisdiction GroupBy Summary</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead className="bg-slate-50 text-[10px] uppercase text-slate-500 border-b border-slate-200">
              <tr><th className="p-2">Country</th><th className="p-2">Txns</th><th className="p-2">Total Volume</th><th className="p-2">Mean</th><th className="p-2">Max</th></tr>
            </thead>
            <tbody className="divide-y divide-slate-100 font-mono">
              {(u5.groupby_country || []).map((g, i) => (
                <tr key={i}><td className="p-2 font-bold">{g.country}</td><td className="p-2">{g.txn_count}</td><td className="p-2">{CURRENCY_FMT(g.total_volume)}</td><td className="p-2">{CURRENCY_FMT(g.mean_amount)}</td><td className="p-2">{CURRENCY_FMT(g.max_amount)}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

function AuditLedgerExplorer({ token }) {
  const [verification, setVerification] = useState(null);
  const [isVerifying, setIsVerifying] = useState(false);

  const runVerify = async () => {
    setIsVerifying(true);
    try {
      const res = await fetch(`${API_BASE}/audit/ledger/verify`, { headers: { Authorization: `Bearer ${token}` } });
      setVerification(await res.json());
    } catch (err) {
      setVerification({ is_valid: false, details: err.message });
    } finally {
      setIsVerifying(false);
    }
  };

  useEffect(() => { runVerify(); }, []);

  return (
    <div className="max-w-5xl mx-auto space-y-5 text-xs">
      <div className="bg-white border border-slate-200 rounded-xl p-6 shadow-sm space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-base font-bold text-slate-900">Cryptographic Audit Ledger (SHA-256 Hash Chain)</h2>
            <p className="text-slate-500 mt-0.5">Append-only Merkle &amp; HMAC-SHA256 verified ledger in PostgreSQL.</p>
          </div>
          <button onClick={runVerify} disabled={isVerifying} className="px-3.5 py-1.5 bg-slate-100 hover:bg-slate-200 border border-slate-300 rounded-lg font-semibold">
            {isVerifying ? 'Verifying...' : 'Re-Verify Chain'}
          </button>
        </div>
        {verification && (
          <div className={`p-4 rounded-lg border ${verification.is_valid ? 'bg-emerald-50 border-emerald-200 text-emerald-900' : 'bg-rose-50 border-rose-200 text-rose-900'}`}>
            <div className="font-bold text-sm">{verification.is_valid ? '✔ Chain Verification PASSED' : '✖ Verification FAILED'}</div>
            <div className="mt-1">{verification.details}</div>
            {verification.merkle_root && <div className="mt-2 font-mono text-[10px]">Merkle Root: {verification.merkle_root}</div>}
          </div>
        )}
      </div>
    </div>
  );
}

// ─────────────────────────────────────────────────────────────
// DASHBOARD VIEW
// ─────────────────────────────────────────────────────────────
function DashboardView({ cases, onSelectCase, onNewCaseClick, onOpenDemoLab, onOpenScenarioStudio }) {
  const [search, setSearch] = useState('');
  const [riskFilter, setRiskFilter] = useState('ALL');
  const highRiskCount = cases.filter(c => (c.risk_score ?? 0) >= 0.50).length;
  const pendingCount = cases.filter(c => ['PENDING_ANALYST_REVIEW', 'MANUAL_REVIEW_REQUIRED', 'INSUFFICIENT_DATA', 'ANALYSIS_FAILED'].includes(c.status)).length;
  const approvedCount = cases.filter(c => c.status === 'APPROVED').length;

  const filteredCases = useMemo(() => cases.filter(c => {
    const tier = String(c.risk_level || '').toUpperCase();
    if (riskFilter === 'HIGH' && !['HIGH', 'CRITICAL'].includes(tier)) return false;
    if (riskFilter === 'PENDING' && !['PENDING_ANALYST_REVIEW', 'MANUAL_REVIEW_REQUIRED', 'INSUFFICIENT_DATA', 'ANALYSIS_FAILED'].includes(c.status)) return false;
    if (search) {
      const q = search.toLowerCase();
      const alert = c.alert_payload || {};
      const prof = (alert.enrichment || {}).customer_profile || {};
      return String(c.alert_id || '').toLowerCase().includes(q)
        || String(c.customer_id || alert.customer_id || '').toLowerCase().includes(q)
        || String(prof.full_name || alert.customer_name || '').toLowerCase().includes(q);
    }
    return true;
  }), [cases, search, riskFilter]);

  return (
    <div className="space-y-6">
      {/* Executive White-Blue Hero Strip */}
      <div className="bg-gradient-to-r from-blue-700 via-blue-600 to-sky-600 rounded-2xl p-6 text-white shadow-sm flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="text-[11px] font-semibold uppercase tracking-widest text-blue-100">Financial Crime Surveillance &amp; SAR Command</div>
          <h1 className="text-2xl font-bold mt-1 tracking-tight">AML Investigation Workbench</h1>
          <p className="text-xs text-blue-100 mt-1 max-w-2xl">
            PostgreSQL-backed multi-detector engine combining Rules (35%), Isolation Forest (25%), and Causal NetworkX Graph (40%).
          </p>
        </div>
        <div className="flex flex-wrap gap-2.5">
          <button onClick={onOpenScenarioStudio} className="px-4 py-2 bg-white text-blue-700 hover:bg-blue-50 rounded-xl text-xs font-bold shadow-sm transition">
            + Open Scenario Studio
          </button>
          <button onClick={onOpenDemoLab} className="px-4 py-2 bg-blue-800/60 hover:bg-blue-800 border border-blue-400/40 text-white rounded-xl text-xs font-bold transition">
            27-Scenario Demo Lab
          </button>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white border border-slate-200 border-t-4 border-t-blue-600 rounded-xl p-4 shadow-sm">
          <div className="text-[11px] font-bold text-slate-500 uppercase tracking-wider">Total Investigations</div>
          <div className="text-3xl font-extrabold text-slate-900 mt-1 tabular-nums">{cases.length}</div>
          <div className="text-[11px] text-slate-400 mt-1">Persisted in PostgreSQL</div>
        </div>
        <div className="bg-white border border-slate-200 border-t-4 border-t-rose-500 rounded-xl p-4 shadow-sm">
          <div className="text-[11px] font-bold text-slate-500 uppercase tracking-wider">High / Critical Risk</div>
          <div className="text-3xl font-extrabold text-rose-600 mt-1 tabular-nums">{highRiskCount}</div>
          <div className="text-[11px] text-slate-400 mt-1">Composite score &ge; 0.50</div>
        </div>
        <div className="bg-white border border-slate-200 border-t-4 border-t-amber-500 rounded-xl p-4 shadow-sm">
          <div className="text-[11px] font-bold text-slate-500 uppercase tracking-wider">Awaiting Review</div>
          <div className="text-3xl font-extrabold text-amber-600 mt-1 tabular-nums">{pendingCount}</div>
          <div className="text-[11px] text-slate-400 mt-1">Analyst / manual gate</div>
        </div>
        <div className="bg-white border border-slate-200 border-t-4 border-t-emerald-500 rounded-xl p-4 shadow-sm">
          <div className="text-[11px] font-bold text-slate-500 uppercase tracking-wider">Approved SARs</div>
          <div className="text-3xl font-extrabold text-emerald-600 mt-1 tabular-nums">{approvedCount}</div>
          <div className="text-[11px] text-slate-400 mt-1">Signed &amp; ledger-hashed</div>
        </div>
      </div>

      {/* Cases Table Card */}
      <div className="bg-white border border-slate-200 rounded-2xl shadow-sm overflow-hidden">
        <div className="p-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3 bg-white">
          <div>
            <h2 className="text-sm font-bold text-slate-900">Investigations &amp; SAR Queue</h2>
            <p className="text-xs text-slate-500 mt-0.5">Select any investigation to inspect customer KYC, Cytoscape graph, FIFO flows, and evidence</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={search}
              onChange={e => setSearch(e.target.value)}
              placeholder="Filter alert, customer ID, name..."
              className="border border-slate-300 rounded-lg px-3 py-1.5 text-xs focus:outline-none focus:ring-2 focus:ring-blue-500 w-56"
            />
            <select value={riskFilter} onChange={e => setRiskFilter(e.target.value)} className="border border-slate-300 rounded-lg px-2.5 py-1.5 text-xs bg-white">
              <option value="ALL">All Cases</option>
              <option value="HIGH">High / Critical Only</option>
              <option value="PENDING">Pending Review</option>
            </select>
            <button onClick={onNewCaseClick} className="px-3.5 py-1.5 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-bold shadow-sm">
              + New Investigation
            </button>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs text-slate-700">
            <thead className="bg-blue-50/60 border-b border-slate-200 text-slate-600 uppercase text-[11px]">
              <tr>
                <th className="py-3 px-4 font-bold">Alert / Case</th>
                <th className="py-3 px-4 font-bold">Customer</th>
                <th className="py-3 px-4 font-bold">Discovered Typologies</th>
                <th className="py-3 px-4 font-bold">Hybrid Score</th>
                <th className="py-3 px-4 font-bold">Status</th>
                <th className="py-3 px-4 text-right font-bold">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {filteredCases.map(c => {
                const alert = c.alert_payload || {};
                const prof = (alert.enrichment || {}).customer_profile || {};
                const findings = c.evidence_pack?.findings || [];
                const typs = [...new Set(findings.map(f => f.finding_code))].slice(0, 3);
                const score = typeof c.risk_score === 'number' ? c.risk_score : null;
                return (
                  <tr key={c.case_id} className="hover:bg-blue-50/40 transition-colors">
                    <td className="py-3 px-4 font-mono font-semibold text-blue-700">
                      {c.alert_id}
                      {c.is_demo && <span className="ml-1.5 text-[9px] px-1.5 py-0.5 rounded bg-blue-100 text-blue-800 font-bold">DEMO</span>}
                      {c.is_custom_scenario && <span className="ml-1.5 text-[9px] px-1.5 py-0.5 rounded bg-sky-100 text-sky-800 font-bold">STUDIO</span>}
                    </td>
                    <td className="py-3 px-4">
                      <span className="font-semibold text-slate-900">{prof.full_name || alert.customer_name || 'N/A'}</span>
                      <span className="text-[11px] text-slate-400 block font-mono">{c.customer_id || alert.customer_id || ''}</span>
                    </td>
                    <td className="py-3 px-4 font-mono text-[11px] text-slate-600">
                      {typs.length > 0 ? typs.join(', ') : 'None'}
                    </td>
                    <td className="py-3 px-4 font-mono font-bold tabular-nums">
                      <span className={`px-2 py-0.5 rounded text-[11px] border ${RISK_BADGE_CLASS(c.risk_level)}`}>
                        {score !== null ? score.toFixed(2) : 'N/A'} ({c.risk_level || 'UNKNOWN'})
                      </span>
                    </td>
                    <td className="py-3 px-4">
                      <span className={`px-2.5 py-0.5 rounded-full text-[10px] font-semibold border ${STATUS_BADGE_CLASS(c.status)}`}>{c.status}</span>
                    </td>
                    <td className="py-3 px-4 text-right">
                      <button onClick={() => onSelectCase(c)} className="px-3 py-1 bg-white hover:bg-blue-600 hover:text-white border border-blue-200 text-blue-700 font-semibold rounded-lg text-xs transition-colors">
                        Inspect &rarr;
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

// ─────────────────────────────────────────────────────────────
// LOGIN VIEW (White & Royal Blue Institutional Split Screen)
// ─────────────────────────────────────────────────────────────
function LoginView({ onLoginSuccess }) {
  const [username, setUsername] = useState('analyst');
  const [password, setPassword] = useState('password123');
  const [error, setError] = useState('');
  const [isLoading, setIsLoading] = useState(false);

  const performLogin = async (user, pass) => {
    setError('');
    setIsLoading(true);
    try {
      const res = await fetch(`${API_BASE}/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: user, password: pass }),
      });
      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        throw new Error(errData.detail || 'Invalid credentials');
      }
      const data = await res.json();
      onLoginSuccess(data.access_token, data.username, data.role);
    } catch (err) {
      setError(err.message || 'Backend unreachable');
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="min-h-screen grid grid-cols-1 lg:grid-cols-12 bg-[#f4f7fb]">
      <div className="lg:col-span-5 flex items-center justify-center p-8 bg-white border-r border-slate-200">
        <div className="max-w-sm w-full space-y-6">
          <div className="flex items-center space-x-3">
            <div className="w-11 h-11 bg-blue-600 text-white rounded-xl flex items-center justify-center font-extrabold text-sm shadow-sm">AML</div>
            <div>
              <h1 className="text-xl font-bold text-slate-900">AML Sentinel</h1>
              <p className="text-xs text-slate-500">Financial Crime Investigation Platform</p>
            </div>
          </div>

          <button type="button" onClick={() => performLogin('analyst', 'password123')} disabled={isLoading} className="w-full py-2.5 bg-blue-600 hover:bg-blue-700 text-white font-bold rounded-xl text-xs shadow-sm transition">
            {isLoading ? 'Signing in...' : '1-Click Sign-In (Compliance Analyst)'}
          </button>

          <div className="relative flex items-center py-1">
            <div className="flex-grow border-t border-slate-200"></div>
            <span className="flex-shrink mx-3 text-[10px] uppercase tracking-wider text-slate-400 font-semibold">Or Credentials</span>
            <div className="flex-grow border-t border-slate-200"></div>
          </div>

          <form onSubmit={(e) => { e.preventDefault(); performLogin(username, password); }} className="space-y-3">
            <div>
              <label className="block text-[11px] font-semibold text-slate-600 mb-1">Username</label>
              <input type="text" value={username} onChange={e => setUsername(e.target.value)} className="w-full border border-slate-300 rounded-xl px-3 py-2 text-xs focus:outline-none focus:ring-2 focus:ring-blue-500" placeholder="Username" required />
            </div>
            <div>
              <label className="block text-[11px] font-semibold text-slate-600 mb-1">Password</label>
              <input type="password" value={password} onChange={e => setPassword(e.target.value)} className="w-full border border-slate-300 rounded-xl px-3 py-2 text-xs focus:outline-none focus:ring-2 focus:ring-blue-500" placeholder="Password" required />
            </div>
            {error && <div className="text-xs text-rose-700 bg-rose-50 p-2.5 rounded-xl border border-rose-200">{error}</div>}
            <button type="submit" disabled={isLoading} className="w-full py-2.5 bg-blue-50 hover:bg-blue-100 text-blue-700 border border-blue-200 rounded-xl text-xs font-bold transition">Sign In</button>
          </form>

          <div className="pt-2 border-t border-slate-100 flex items-center justify-between text-[11px]">
            <span className="text-slate-400">Quick role switch:</span>
            <div className="flex space-x-1.5">
              <button onClick={() => performLogin('analyst', 'password123')} className="px-2.5 py-1 bg-blue-50 border border-blue-200 rounded-lg text-blue-700 font-semibold hover:bg-blue-100">analyst</button>
              <button onClick={() => performLogin('manager', 'password123')} className="px-2.5 py-1 bg-blue-50 border border-blue-200 rounded-lg text-blue-700 font-semibold hover:bg-blue-100">manager</button>
              <button onClick={() => performLogin('admin', 'password123')} className="px-2.5 py-1 bg-blue-50 border border-blue-200 rounded-lg text-blue-700 font-semibold hover:bg-blue-100">admin</button>
            </div>
          </div>
        </div>
      </div>

      <div className="hidden lg:flex lg:col-span-7 bg-gradient-to-br from-blue-800 via-blue-700 to-sky-600 text-white p-12 flex-col justify-between">
        <div>
          <span className="px-3 py-1 rounded-full bg-white/15 border border-white/25 text-xs font-semibold">PostgreSQL Source of Truth &bull; Zero Typology Leakage</span>
          <h2 className="text-3xl font-extrabold mt-6 leading-tight">Evidence-Driven Anti-Money Laundering &amp; SAR Investigation Studio</h2>
          <p className="text-sm text-blue-100 mt-3 max-w-xl">
            Independently discovers structuring, fan-in/fan-out, multi-hop layering, circular flows, rapid pass-through, and cross-border chains from verified financial records.
          </p>
        </div>
        <div className="grid grid-cols-3 gap-4 text-xs">
          <div className="bg-white/10 border border-white/20 rounded-xl p-4">
            <div className="font-bold text-sm">35% Rules Engine</div>
            <p className="text-blue-100 mt-1">Deterministic YAML thresholds &amp; jurisdiction risk controls.</p>
          </div>
          <div className="bg-white/10 border border-white/20 rounded-xl p-4">
            <div className="font-bold text-sm">25% Isolation Forest</div>
            <p className="text-blue-100 mt-1">Managed population artifact with robust MAD attribution.</p>
          </div>
          <div className="bg-white/10 border border-white/20 rounded-xl p-4">
            <div className="font-bold text-sm">40% Causal Graph</div>
            <p className="text-blue-100 mt-1">12 NetworkX typologies + FIFO flow conservation.</p>
          </div>
        </div>
      </div>
    </div>
  );
}

// ─────────────────────────────────────────────────────────────
// AML SCENARIO STUDIO (Dynamic Customer, Account, Txn, CSV & Investigation)
// ─────────────────────────────────────────────────────────────
function ScenarioStudioView({ token, currentRole, onOpenInvestigation }) {
  const [studioTab, setStudioTab] = useState('customer'); // customer | accounts | transactions | csv | run
  const [mode, setMode] = useState('NEW'); // NEW | EXISTING
  const [customers, setCustomers] = useState([]);
  const [selectedCustomerId, setSelectedCustomerId] = useState('');
  const [customerBundle, setCustomerBundle] = useState(null);
  const [accounts, setAccounts] = useState([]);
  const [txns, setTxns] = useState([]);
  const [savedScenarios, setSavedScenarios] = useState([]);
  const [banner, setBanner] = useState(null);
  const [errorMsg, setErrorMsg] = useState('');
  const [busy, setBusy] = useState(false);

  // Mode A: Customer & KYC Builder form
  const [custForm, setCustForm] = useState({
    customer_id: '',
    full_name: '',
    date_of_birth: '1992-05-14',
    onboarding_date: '',
    occupation: 'Software Engineer',
    customer_type: 'INDIVIDUAL',
    country_of_residence: 'IN',
    nationality: 'IN',
    declared_income: 120000,
    risk_rating: 'LOW',
    kyc_verification_status: 'VERIFIED',
    identity_document_type: 'PAN',
    identity_document_reference: '',
    address_verification_status: 'VERIFIED',
    source_of_funds: 'Salaried Employment',
    source_of_wealth: 'Income Savings',
  });

  // Account & Ownership Builder form
  const [accForm, setAccForm] = useState({
    account_id: '',
    account_type: 'SAVINGS',
    bank_name: 'National Commercial Bank',
    country: 'IN',
    currency: 'INR',
    account_status: 'ACTIVE',
    current_balance: 250000,
    opened_date: '',
    is_joint: false,
  });
  const [ownForm, setOwnForm] = useState({
    account_id: '',
    customer_id: '',
    ownership_role: 'JOINT_HOLDER',
    ownership_percentage: 50,
  });

  // Single Transaction form
  const [txForm, setTxForm] = useState({
    from_account_id: '',
    to_account_id: 'EXT_US_VENDOR_01',
    sender_customer_id: '',
    receiver_customer_id: '',
    amount: 20000,
    currency: 'INR',
    origin_country: 'IN',
    destination_country: 'US',
    timestamp: new Date().toISOString().slice(0, 16),
    transaction_type: 'WIRE',
    channel: 'ONLINE',
    purpose: 'Vendor Payment',
    reference_id: '',
    status: 'SETTLED',
    description: '',
    documented_explanation: '',
  });

  // Bulk / Multi-row builder
  const [bulkRows, setBulkRows] = useState([]);
  const [txnSearch, setTxnSearch] = useState('');
  const [txnStatusFilter, setTxnStatusFilter] = useState('');
  const [editingTxnId, setEditingTxnId] = useState(null);
  const [editTxnFields, setEditTxnFields] = useState({ amount: 0, status: 'SETTLED', purpose: '' });

  // CSV import
  const [csvText, setCsvText] = useState('from_account_id,to_account_id,amount,currency,origin_country,destination_country,timestamp,transaction_type,channel,purpose,status\n');
  const [csvPreview, setCsvPreview] = useState(null);

  // Investigation Time-Window & Scenario Save
  const [timeWindow, setTimeWindow] = useState('30d');
  const [lookbackDays, setLookbackDays] = useState(365);
  const [customStart, setCustomStart] = useState('');
  const [customEnd, setCustomEnd] = useState('');
  const [scenarioTitle, setScenarioTitle] = useState('');

  const headers = useMemo(() => ({
    Authorization: `Bearer ${token}`,
    'Content-Type': 'application/json',
  }), [token]);

  const loadCustomersAndScenarios = async () => {
    try {
      const [cRes, sRes] = await Promise.all([
        fetch(`${API_BASE}/customers?include_demo=true`, { headers }),
        fetch(`${API_BASE}/studio/scenarios`, { headers }),
      ]);
      if (cRes.ok) setCustomers(await cRes.json());
      if (sRes.ok) setSavedScenarios(await sRes.json());
    } catch (e) {
      setErrorMsg(String(e));
    }
  };

  const loadCustomerWorkspace = async (cid) => {
    if (!cid) return;
    setSelectedCustomerId(cid);
    setErrorMsg('');
    try {
      const [rRes, aRes, tRes] = await Promise.all([
        fetch(`${API_BASE}/customers/${encodeURIComponent(cid)}/readiness`, { headers }),
        fetch(`${API_BASE}/customers/${encodeURIComponent(cid)}/accounts`, { headers }),
        fetch(`${API_BASE}/studio/transactions?customer_id=${encodeURIComponent(cid)}&limit=500`, { headers }),
      ]);
      if (rRes.ok) setCustomerBundle(await rRes.json());
      if (aRes.ok) {
        const accList = await aRes.json();
        setAccounts(accList);
        if (accList.length > 0) {
          setTxForm(f => ({ ...f, from_account_id: f.from_account_id || accList[0].account_id }));
          setOwnForm(o => ({ ...o, account_id: o.account_id || accList[0].account_id }));
        }
      }
      if (tRes.ok) setTxns(await tRes.json());
    } catch (e) {
      setErrorMsg(String(e));
    }
  };

  useEffect(() => {
    if (token) loadCustomersAndScenarios();
  }, [token]);

  const handleCreateCustomer = async (e) => {
    e.preventDefault();
    setBusy(true);
    setErrorMsg('');
    setBanner(null);
    try {
      const res = await fetch(`${API_BASE}/studio/customers`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          ...custForm,
          customer_id: custForm.customer_id?.trim() || null,
          onboarding_date: custForm.onboarding_date || null,
          declared_income: Number(custForm.declared_income || 0),
          identity_document_reference: custForm.identity_document_reference?.trim() || null,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || 'Customer creation failed');
      setBanner(`Customer ${data.customer_id} (${data.full_name}) persisted to PostgreSQL.`);
      await loadCustomersAndScenarios();
      await loadCustomerWorkspace(data.customer_id);
      setStudioTab('accounts');
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleCreateAccount = async (e) => {
    e.preventDefault();
    if (!selectedCustomerId) return setErrorMsg('Select or create a customer first.');
    setBusy(true);
    setErrorMsg('');
    try {
      const res = await fetch(`${API_BASE}/studio/accounts`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          ...accForm,
          account_id: accForm.account_id.trim() || null,
          customer_id: selectedCustomerId,
          current_balance: accForm.current_balance !== '' ? Number(accForm.current_balance) : null,
          opened_date: accForm.opened_date || null,
          is_joint: Boolean(accForm.is_joint),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || 'Account creation failed');
      setBanner(`Account ${data.account_id} (${data.currency}) created for ${selectedCustomerId}.`);
      setAccForm(f => ({ ...f, account_id: '' }));
      await loadCustomerWorkspace(selectedCustomerId);
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleLinkOwnership = async (e) => {
    e.preventDefault();
    setBusy(true);
    setErrorMsg('');
    try {
      const res = await fetch(`${API_BASE}/studio/account-ownerships`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          ...ownForm,
          ownership_percentage: Number(ownForm.ownership_percentage),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || 'Ownership link failed');
      setBanner(`Linked ${data.customer_id} as ${data.ownership_role} on ${data.account_id}.`);
      await loadCustomerWorkspace(selectedCustomerId);
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleCreateSingleTxn = async (e) => {
    e.preventDefault();
    if (!selectedCustomerId) return setErrorMsg('Select or create a customer first.');
    setBusy(true);
    setErrorMsg('');
    try {
      const ownedIds = new Set(accounts.map(a => a.account_id));
      const matchedAccountId = ownedIds.has(txForm.from_account_id)
        ? txForm.from_account_id
        : (ownedIds.has(txForm.to_account_id) ? txForm.to_account_id : (accounts[0]?.account_id || null));
      const docExp = (txForm.documented_explanation || '').trim();
      const payload = {
        from_account_id: txForm.from_account_id,
        to_account_id: txForm.to_account_id,
        sender_customer_id: txForm.sender_customer_id?.trim() || null,
        receiver_customer_id: txForm.receiver_customer_id?.trim() || null,
        account_id: matchedAccountId,
        amount: Number(txForm.amount),
        currency: txForm.currency,
        origin_country: txForm.origin_country,
        destination_country: txForm.destination_country,
        timestamp: txForm.timestamp ? new Date(txForm.timestamp).toISOString() : null,
        transaction_type: txForm.transaction_type,
        channel: txForm.channel,
        purpose: txForm.purpose,
        reference_id: txForm.reference_id.trim() || null,
        status: txForm.status,
        description: txForm.description?.trim() || null,
        metadata_json: docExp ? { documented_explanation: docExp } : null,
      };
      const res = await fetch(`${API_BASE}/studio/transactions`, {
        method: 'POST',
        headers,
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || 'Transaction creation failed');
      setBanner(`Transaction ${data.txn_id} (${data.currency} ${data.amount}) saved (${data.status}).`);
      setTxForm(f => ({ ...f, reference_id: '' }));
      await loadCustomerWorkspace(selectedCustomerId);
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const populateTemplateBulkRows = (preset) => {
    const primaryAcc = accounts[0]?.account_id;
    if (!primaryAcc) return setErrorMsg('Create at least one account before generating editable transaction rows.');
    const secAcc = accounts[1]?.account_id || `${primaryAcc}_HOP2`;
    const now = Date.now();
    const isoAt = (hrsAgo) => new Date(now - hrsAgo * 3600 * 1000).toISOString();
    let rows = [];
    if (preset === 'NORMAL_US') {
      rows = [{ from_account_id: primaryAcc, to_account_id: 'EXT_US_SUPPLIER', amount: 20000, currency: 'INR', origin_country: 'IN', destination_country: 'US', timestamp: isoAt(12), transaction_type: 'WIRE', channel: 'ONLINE', purpose: 'Consulting Invoice', status: 'SETTLED' }];
    } else if (preset === 'REPEATED_US') {
      rows = Array.from({ length: 12 }, (_, i) => ({
        from_account_id: primaryAcc, to_account_id: `EXT_US_RECV_${i % 3}`, amount: 20000, currency: 'INR', origin_country: 'IN', destination_country: 'US', timestamp: isoAt(12 - i * 0.5), transaction_type: 'WIRE', channel: 'ONLINE', purpose: 'Repeated Transfer', status: 'SETTLED',
      }));
    } else if (preset === 'STRUCTURING') {
      rows = Array.from({ length: 7 }, (_, i) => ({
        from_account_id: primaryAcc, to_account_id: `EXT_CASH_DEST_${i}`, amount: 47500, currency: 'INR', origin_country: 'IN', destination_country: 'IN', timestamp: isoAt(30 - i * 3), transaction_type: 'CASH_DEPOSIT', channel: 'BRANCH', purpose: 'Split Deposit', status: 'SETTLED',
      }));
    } else if (preset === 'FAN_IN') {
      rows = Array.from({ length: 5 }, (_, i) => ({
        from_account_id: `EXT_SENDER_${i + 1}`, to_account_id: primaryAcc, amount: 95000 + i * 5000, currency: 'INR', origin_country: 'IN', destination_country: 'IN', timestamp: isoAt(20 - i * 2), transaction_type: 'NEFT', channel: 'ONLINE', purpose: 'Collection', status: 'SETTLED',
      }));
    } else if (preset === 'FAN_OUT') {
      rows = Array.from({ length: 5 }, (_, i) => ({
        from_account_id: primaryAcc, to_account_id: `EXT_BENEFICIARY_${i + 1}`, amount: 110000, currency: 'INR', origin_country: 'IN', destination_country: 'IN', timestamp: isoAt(10 - i), transaction_type: 'IMPS', channel: 'ONLINE', purpose: 'Disbursement', status: 'SETTLED',
      }));
    } else if (preset === 'RAPID_PASS_THROUGH') {
      rows = [
        { from_account_id: 'EXT_ORIGIN_CORP', to_account_id: primaryAcc, amount: 480000, currency: 'INR', origin_country: 'IN', destination_country: 'IN', timestamp: isoAt(8), transaction_type: 'RTGS', channel: 'ONLINE', purpose: 'Inbound Wire', status: 'SETTLED' },
        { from_account_id: primaryAcc, to_account_id: 'EXT_OFFSHORE_HOLD', amount: 465000, currency: 'INR', origin_country: 'IN', destination_country: 'AE', timestamp: isoAt(5), transaction_type: 'WIRE', channel: 'ONLINE', purpose: 'Outbound Remittance', status: 'SETTLED' },
      ];
    } else if (preset === 'CIRCULAR') {
      if (accounts.length < 3) return setErrorMsg('Circular flow needs at least 3 internal accounts for this customer.');
      rows = [
        { from_account_id: accounts[0].account_id, to_account_id: accounts[1].account_id, amount: 320000, currency: 'INR', origin_country: 'IN', destination_country: 'IN', timestamp: isoAt(12), transaction_type: 'INTERNAL_TRANSFER', channel: 'ONLINE', purpose: 'Leg 1', status: 'SETTLED' },
        { from_account_id: accounts[1].account_id, to_account_id: accounts[2].account_id, amount: 310000, currency: 'INR', origin_country: 'IN', destination_country: 'IN', timestamp: isoAt(8), transaction_type: 'INTERNAL_TRANSFER', channel: 'ONLINE', purpose: 'Leg 2', status: 'SETTLED' },
        { from_account_id: accounts[2].account_id, to_account_id: accounts[0].account_id, amount: 300000, currency: 'INR', origin_country: 'IN', destination_country: 'IN', timestamp: isoAt(4), transaction_type: 'INTERNAL_TRANSFER', channel: 'ONLINE', purpose: 'Return Leg', status: 'SETTLED' },
      ];
    } else if (preset === 'DORMANT') {
      rows = [
        { from_account_id: 'EXT_OLD_EMP', to_account_id: primaryAcc, amount: 5000, currency: 'INR', origin_country: 'IN', destination_country: 'IN', timestamp: isoAt(24 * 140), transaction_type: 'NEFT', channel: 'ONLINE', purpose: 'Old Credit', status: 'SETTLED' },
        { from_account_id: 'EXT_BURST_A', to_account_id: primaryAcc, amount: 260000, currency: 'INR', origin_country: 'IN', destination_country: 'IN', timestamp: isoAt(10), transaction_type: 'RTGS', channel: 'ONLINE', purpose: 'Wake Credit', status: 'SETTLED' },
        { from_account_id: primaryAcc, to_account_id: secAcc, amount: 240000, currency: 'INR', origin_country: 'IN', destination_country: 'AE', timestamp: isoAt(6), transaction_type: 'WIRE', channel: 'ONLINE', purpose: 'Wake Debit', status: 'SETTLED' },
      ];
    } else if (preset === 'ESTABLISHED_SURGE') {
      const priorSalary = Array.from({ length: 3 }, (_, m) => ({
        from_account_id: 'EXT_PAYROLL_CORP', to_account_id: primaryAcc, amount: 115000, currency: 'INR', origin_country: 'IN', destination_country: 'IN', timestamp: isoAt(24 * (75 - m * 30)), transaction_type: 'NEFT', channel: 'ONLINE', purpose: 'Monthly Salary Credit', status: 'SETTLED',
      }));
      const priorRoutine = Array.from({ length: 12 }, (_, i) => ({
        from_account_id: primaryAcc, to_account_id: i % 2 === 0 ? 'EXT_LANDLORD_IN' : 'EXT_UTILITY_BILL', amount: i % 2 === 0 ? 28000 : 8500, currency: 'INR', origin_country: 'IN', destination_country: 'IN', timestamp: isoAt(24 * (70 - i * 4.5)), transaction_type: 'UPI', channel: 'MOBILE', purpose: i % 2 === 0 ? 'Monthly Rent' : 'Utilities & Living', status: 'SETTLED',
      }));
      const recentSurge = [
        { from_account_id: 'EXT_NEW_SYN_SRC', to_account_id: primaryAcc, amount: 485000, currency: 'INR', origin_country: 'IN', destination_country: 'IN', timestamp: isoAt(14), transaction_type: 'RTGS', channel: 'ONLINE', purpose: 'Short-Notice Capital Inflow', status: 'SETTLED' },
        { from_account_id: primaryAcc, to_account_id: 'EXT_AE_NEW_BENEF', amount: 450000, currency: 'INR', origin_country: 'IN', destination_country: 'AE', timestamp: isoAt(9), transaction_type: 'WIRE', channel: 'ONLINE', purpose: 'New Cross-Border Remittance', status: 'SETTLED' },
        { from_account_id: primaryAcc, to_account_id: 'EXT_SG_NEW_BENEF', amount: 185000, currency: 'INR', origin_country: 'IN', destination_country: 'SG', timestamp: isoAt(3), transaction_type: 'WIRE', channel: 'WEB', purpose: 'Urgent Offshore Settlement', status: 'SETTLED' },
      ];
      rows = [...priorSalary, ...priorRoutine, ...recentSurge];
    }
    setBulkRows(rows);
    setBanner(`Populated ${rows.length} editable transaction rows (${preset}). Review or edit before committing to PostgreSQL.`);
  };

  const handleCommitBulk = async () => {
    if (bulkRows.length === 0) return;
    setBusy(true);
    setErrorMsg('');
    try {
      const ownedIds = new Set(accounts.map(a => a.account_id));
      const payload = {
        transactions: bulkRows.map(r => ({
          ...r,
          account_id: ownedIds.has(r.from_account_id)
            ? r.from_account_id
            : (ownedIds.has(r.to_account_id) ? r.to_account_id : (accounts[0]?.account_id || null)),
          amount: Number(r.amount),
        })),
      };
      const res = await fetch(`${API_BASE}/studio/transactions/bulk`, { method: 'POST', headers, body: JSON.stringify(payload) });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || 'Bulk transaction insert failed');
      setBanner(`Committed ${data.created_count} transactions atomically to PostgreSQL.`);
      setBulkRows([]);
      await loadCustomerWorkspace(selectedCustomerId);
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleCsvAction = async (dryRun) => {
    setBusy(true);
    setErrorMsg('');
    try {
      const res = await fetch(`${API_BASE}/studio/transactions/import-csv`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          csv_content: csvText,
          dry_run: dryRun,
          default_account_id: accounts[0]?.account_id || null,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail));
      setCsvPreview(data);
      if (!dryRun) {
        setBanner(`Imported ${data.valid_count} CSV transactions into PostgreSQL.`);
        await loadCustomerWorkspace(selectedCustomerId);
      }
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleSaveTxnEdit = async (txnId) => {
    setBusy(true);
    setErrorMsg('');
    try {
      const res = await fetch(`${API_BASE}/studio/transactions/${encodeURIComponent(txnId)}`, {
        method: 'PUT',
        headers,
        body: JSON.stringify({
          amount: Number(editTxnFields.amount),
          status: editTxnFields.status,
          purpose: editTxnFields.purpose,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || 'Update failed');
      setEditingTxnId(null);
      setBanner(`Updated transaction ${txnId} (audit ledger recorded).`);
      await loadCustomerWorkspace(selectedCustomerId);
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteTxn = async (txnId) => {
    setBusy(true);
    setErrorMsg('');
    try {
      const res = await fetch(`${API_BASE}/studio/transactions/${encodeURIComponent(txnId)}`, { method: 'DELETE', headers });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || 'Delete failed (Manager/Admin role required)');
      setBanner(`Deleted transaction ${txnId} with audit trail preserved.`);
      await loadCustomerWorkspace(selectedCustomerId);
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleRunStudioInvestigation = async () => {
    if (!selectedCustomerId) return setErrorMsg('Select or create a customer first.');
    setBusy(true);
    setErrorMsg('');
    try {
      let savedId = null;
      if (scenarioTitle.trim()) {
        const sRes = await fetch(`${API_BASE}/studio/scenarios`, {
          method: 'POST',
          headers,
          body: JSON.stringify({
            title: scenarioTitle.trim(),
            mode: mode === 'NEW' ? 'NEW_CUSTOMER' : 'EXISTING_CUSTOMER',
            customer_id: selectedCustomerId,
            time_window_label: timeWindow,
            lookback_days: Number(lookbackDays || 30),
            window_start: customStart ? new Date(customStart).toISOString() : null,
            window_end: customEnd ? new Date(customEnd).toISOString() : null,
          }),
        });
        if (sRes.ok) savedId = (await sRes.json()).scenario_id;
      }

      const res = await fetch(`${API_BASE}/studio/investigations`, {
        method: 'POST',
        headers,
        body: JSON.stringify({
          customer_id: selectedCustomerId,
          scenario_id: savedId,
          time_window_label: timeWindow,
          lookback_days: Number(lookbackDays || 365),
          window_start: customStart ? new Date(customStart).toISOString() : null,
          window_end: customEnd ? new Date(customEnd).toISOString() : null,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || 'Investigation execution failed');
      onOpenInvestigation(data);
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const filteredTxns = useMemo(() => txns.filter(t => {
    if (txnStatusFilter && t.status !== txnStatusFilter) return false;
    if (txnSearch) {
      const q = txnSearch.toLowerCase();
      return (t.txn_id || '').toLowerCase().includes(q)
        || (t.from_account_id || '').toLowerCase().includes(q)
        || (t.to_account_id || '').toLowerCase().includes(q)
        || (t.purpose || '').toLowerCase().includes(q);
    }
    return true;
  }), [txns, txnStatusFilter, txnSearch]);

  return (
    <div className="space-y-5">
      <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-slate-900">AML Scenario Studio &amp; Custom Investigation Engine</h2>
          <p className="text-xs text-slate-500 mt-1">
            Create custom customers, KYC records, multi-accounts, joint ownerships, and transactions in PostgreSQL—then execute the real Rules, Isolation Forest, and Graph detectors.
          </p>
        </div>
        <div className="flex items-center space-x-2">
          <button onClick={() => setMode('NEW')} className={`px-3 py-1.5 rounded-lg text-xs font-semibold border ${mode === 'NEW' ? 'bg-blue-600 text-white border-blue-700' : 'bg-white text-slate-700 border-slate-300'}`}>
            Mode A: New Customer
          </button>
          <button onClick={() => setMode('EXISTING')} className={`px-3 py-1.5 rounded-lg text-xs font-semibold border ${mode === 'EXISTING' ? 'bg-blue-600 text-white border-blue-700' : 'bg-white text-slate-700 border-slate-300'}`}>
            Mode B: Existing Customer
          </button>
        </div>
      </div>

      {banner && <div className="bg-emerald-50 border border-emerald-200 text-emerald-800 px-4 py-2.5 rounded-lg text-xs font-medium">{banner}</div>}
      {errorMsg && <div className="bg-red-50 border border-red-200 text-red-700 px-4 py-2.5 rounded-lg text-xs font-medium">{errorMsg}</div>}

      {/* Mode B: Existing Customer Selector */}
      {mode === 'EXISTING' && (
        <div className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm flex flex-wrap items-center gap-3">
          <label className="text-xs font-bold text-slate-700">Select Existing Customer:</label>
          <select
            value={selectedCustomerId}
            onChange={e => loadCustomerWorkspace(e.target.value)}
            className="flex-1 min-w-[260px] bg-white border border-slate-300 rounded-lg px-3 py-2 text-xs"
          >
            <option value="">-- Choose a customer from PostgreSQL --</option>
            {customers.map(c => (
              <option key={c.customer_id} value={c.customer_id}>
                {c.customer_id} — {c.full_name || c.name} ({c.occupation}, {c.risk_rating}) {c.is_demo ? '[DEMO]' : ''}
              </option>
            ))}
          </select>
        </div>
      )}

      {/* Active Customer Context Bar */}
      {customerBundle && (
        <div className="bg-gradient-to-r from-blue-700 to-blue-600 text-white rounded-xl p-4 flex flex-wrap items-center justify-between gap-4 text-xs shadow-sm">
          <div>
            <span className="text-blue-100 uppercase text-[10px] block">Active Investigation Subject</span>
            <span className="font-bold text-sm">{customerBundle.customer?.full_name} ({customerBundle.customer_id})</span>
            <span className="ml-3 text-blue-100">{customerBundle.customer?.occupation} &bull; KYC: <strong>{customerBundle.kyc_verification_status}</strong></span>
          </div>
          <div className="flex items-center space-x-4">
            <span>Accounts: <strong>{accounts.length}</strong></span>
            <span>Transactions: <strong>{txns.length}</strong></span>
            <button onClick={() => setStudioTab('run')} className="px-3.5 py-1.5 bg-white text-blue-700 hover:bg-blue-50 rounded-lg font-bold shadow-sm">
              Configure &amp; Run Investigation &rarr;
            </button>
          </div>
        </div>
      )}

      {/* Studio Sub-Navigation */}
      <div className="flex flex-wrap gap-2">
        {[
          { id: 'customer', label: '1. Customer & KYC' },
          { id: 'accounts', label: `2. Accounts & Ownership (${accounts.length})` },
          { id: 'transactions', label: `3. Transaction Studio (${txns.length})` },
          { id: 'csv', label: '4. CSV Import & Preview' },
          { id: 'run', label: '5. Time Window & Run' },
        ].map(t => (
          <button
            key={t.id}
            onClick={() => setStudioTab(t.id)}
            className={`px-3.5 py-2 rounded-lg text-xs font-semibold border transition ${studioTab === t.id ? 'bg-blue-600 text-white border-blue-600 shadow-sm' : 'bg-white text-slate-700 border-slate-200 hover:bg-blue-50 hover:text-blue-700'}`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* TAB 1: CUSTOMER & KYC BUILDER */}
      {studioTab === 'customer' && (
        <form onSubmit={handleCreateCustomer} className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <div><label className="font-semibold block mb-1">Customer ID (optional)</label><input value={custForm.customer_id} onChange={e => setCustForm({ ...custForm, customer_id: e.target.value })} className="w-full border border-slate-300 rounded px-2.5 py-1.5 font-mono" placeholder="Auto-generated if blank" /></div>
          <div><label className="font-semibold block mb-1">Full Name *</label><input required value={custForm.full_name} onChange={e => setCustForm({ ...custForm, full_name: e.target.value })} className="w-full border border-slate-300 rounded px-2.5 py-1.5" placeholder="e.g. Rohan Mehta" /></div>
          <div><label className="font-semibold block mb-1">Occupation *</label><input required value={custForm.occupation} onChange={e => setCustForm({ ...custForm, occupation: e.target.value })} className="w-full border border-slate-300 rounded px-2.5 py-1.5" /></div>
          <div><label className="font-semibold block mb-1">Date of Birth</label><input type="date" value={custForm.date_of_birth} onChange={e => setCustForm({ ...custForm, date_of_birth: e.target.value })} className="w-full border border-slate-300 rounded px-2.5 py-1.5" /></div>
          <div><label className="font-semibold block mb-1">Onboarding Date (Customer Tenure)</label><input type="date" value={custForm.onboarding_date} onChange={e => setCustForm({ ...custForm, onboarding_date: e.target.value })} className="w-full border border-slate-300 rounded px-2.5 py-1.5" /></div>
          <div><label className="font-semibold block mb-1">Customer Type</label><select value={custForm.customer_type} onChange={e => setCustForm({ ...custForm, customer_type: e.target.value })} className="w-full border border-slate-300 rounded px-2.5 py-1.5"><option value="INDIVIDUAL">INDIVIDUAL</option><option value="BUSINESS">BUSINESS</option><option value="SME">SME</option><option value="CORPORATE">CORPORATE</option></select></div>
          <div><label className="font-semibold block mb-1">Country of Residence</label><input value={custForm.country_of_residence} onChange={e => setCustForm({ ...custForm, country_of_residence: e.target.value })} className="w-full border border-slate-300 rounded px-2.5 py-1.5" /></div>
          <div><label className="font-semibold block mb-1">Nationality</label><input value={custForm.nationality} onChange={e => setCustForm({ ...custForm, nationality: e.target.value })} className="w-full border border-slate-300 rounded px-2.5 py-1.5" /></div>
          <div><label className="font-semibold block mb-1">Declared Monthly Income (INR)</label><input type="number" min="0" value={custForm.declared_income} onChange={e => setCustForm({ ...custForm, declared_income: e.target.value })} className="w-full border border-slate-300 rounded px-2.5 py-1.5" /></div>
          <div><label className="font-semibold block mb-1">Risk Classification</label><select value={custForm.risk_rating} onChange={e => setCustForm({ ...custForm, risk_rating: e.target.value })} className="w-full border border-slate-300 rounded px-2.5 py-1.5"><option value="LOW">LOW</option><option value="MEDIUM">MEDIUM</option><option value="HIGH">HIGH</option></select></div>
          <div><label className="font-semibold block mb-1">KYC Verification Status</label><select value={custForm.kyc_verification_status} onChange={e => setCustForm({ ...custForm, kyc_verification_status: e.target.value })} className="w-full border border-slate-300 rounded px-2.5 py-1.5"><option value="VERIFIED">VERIFIED</option><option value="PENDING">PENDING</option><option value="MISSING">MISSING (Do Not Fabricate)</option><option value="REJECTED">REJECTED</option></select></div>
          <div><label className="font-semibold block mb-1">Address Verification Status</label><select value={custForm.address_verification_status} onChange={e => setCustForm({ ...custForm, address_verification_status: e.target.value })} className="w-full border border-slate-300 rounded px-2.5 py-1.5"><option value="VERIFIED">VERIFIED</option><option value="PENDING">PENDING</option><option value="MISSING">MISSING</option><option value="REJECTED">REJECTED</option></select></div>
          <div><label className="font-semibold block mb-1">Source of Funds</label><input value={custForm.source_of_funds} onChange={e => setCustForm({ ...custForm, source_of_funds: e.target.value })} className="w-full border border-slate-300 rounded px-2.5 py-1.5" /></div>
          <div><label className="font-semibold block mb-1">Source of Wealth</label><input value={custForm.source_of_wealth} onChange={e => setCustForm({ ...custForm, source_of_wealth: e.target.value })} className="w-full border border-slate-300 rounded px-2.5 py-1.5" /></div>
          <div><label className="font-semibold block mb-1">ID Document Type</label><input value={custForm.identity_document_type} onChange={e => setCustForm({ ...custForm, identity_document_type: e.target.value })} className="w-full border border-slate-300 rounded px-2.5 py-1.5" /></div>
          <div><label className="font-semibold block mb-1">ID Document Reference</label><input value={custForm.identity_document_reference} onChange={e => setCustForm({ ...custForm, identity_document_reference: e.target.value })} className="w-full border border-slate-300 rounded px-2.5 py-1.5" placeholder="e.g. PAN-REF-1001" /></div>
          <div className="md:col-span-2 flex items-end"><button disabled={busy} type="submit" className="w-full py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-lg font-bold">{busy ? 'Saving...' : 'Create Customer in PostgreSQL'}</button></div>
        </form>
      )}

      {/* TAB 2: ACCOUNTS & OWNERSHIP */}
      {studioTab === 'accounts' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
          <form onSubmit={handleCreateAccount} className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-3">
            <h3 className="font-bold text-sm text-slate-900">Create Bank Account</h3>
            <div className="grid grid-cols-2 gap-3">
              <div><label className="font-semibold block mb-1">Account ID (optional)</label><input value={accForm.account_id} onChange={e => setAccForm({ ...accForm, account_id: e.target.value })} placeholder="Auto-generated if blank" className="w-full border border-slate-300 rounded px-2 py-1.5" /></div>
              <div><label className="font-semibold block mb-1">Account Type</label><select value={accForm.account_type} onChange={e => setAccForm({ ...accForm, account_type: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1.5"><option value="SAVINGS">SAVINGS</option><option value="CURRENT">CURRENT</option><option value="CORPORATE">CORPORATE</option><option value="JOINT">JOINT</option></select></div>
              <div><label className="font-semibold block mb-1">Bank Name</label><input value={accForm.bank_name} onChange={e => setAccForm({ ...accForm, bank_name: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1.5" /></div>
              <div><label className="font-semibold block mb-1">Currency</label><select value={accForm.currency} onChange={e => setAccForm({ ...accForm, currency: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1.5">{['INR','USD','EUR','GBP','AED','SGD'].map(c => <option key={c} value={c}>{c}</option>)}</select></div>
              <div><label className="font-semibold block mb-1">Country</label><input value={accForm.country} onChange={e => setAccForm({ ...accForm, country: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1.5" /></div>
              <div><label className="font-semibold block mb-1">Status</label><select value={accForm.account_status} onChange={e => setAccForm({ ...accForm, account_status: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1.5"><option value="ACTIVE">ACTIVE</option><option value="DORMANT">DORMANT</option><option value="FROZEN">FROZEN</option></select></div>
              <div><label className="font-semibold block mb-1">Current Balance</label><input type="number" step="0.01" min="0" value={accForm.current_balance} onChange={e => setAccForm({ ...accForm, current_balance: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1.5" /></div>
              <div><label className="font-semibold block mb-1">Account Opened Date</label><input type="date" value={accForm.opened_date} onChange={e => setAccForm({ ...accForm, opened_date: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1.5" /></div>
              <div className="col-span-2 flex items-center gap-2 pt-1">
                <input id="acc-joint-flag" type="checkbox" checked={Boolean(accForm.is_joint)} onChange={e => setAccForm({ ...accForm, is_joint: e.target.checked })} className="rounded border-slate-300" />
                <label htmlFor="acc-joint-flag" className="font-semibold text-slate-700">Joint / Multi-Party Account (`is_joint`)</label>
              </div>
            </div>
            <button disabled={busy} type="submit" className="px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-lg font-bold">Add Account</button>
          </form>

          <form onSubmit={handleLinkOwnership} className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-3">
            <h3 className="font-bold text-sm text-slate-900">Link Joint / Beneficial Ownership</h3>
            <div className="grid grid-cols-2 gap-3">
              <div><label className="font-semibold block mb-1">Account</label><select value={ownForm.account_id} onChange={e => setOwnForm({ ...ownForm, account_id: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1.5"><option value="">-- Select Account --</option>{accounts.map(a => <option key={a.account_id} value={a.account_id}>{a.account_id}</option>)}</select></div>
              <div><label className="font-semibold block mb-1">Co-Owner Customer ID</label><select value={ownForm.customer_id} onChange={e => setOwnForm({ ...ownForm, customer_id: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1.5"><option value="">-- Select Customer --</option>{customers.map(c => <option key={c.customer_id} value={c.customer_id}>{c.customer_id} ({c.full_name || c.name})</option>)}</select></div>
              <div><label className="font-semibold block mb-1">Ownership Role</label><select value={ownForm.ownership_role} onChange={e => setOwnForm({ ...ownForm, ownership_role: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1.5"><option value="JOINT_HOLDER">JOINT_HOLDER</option><option value="BENEFICIAL_OWNER">BENEFICIAL_OWNER</option><option value="AUTHORIZED_SIGNATORY">AUTHORIZED_SIGNATORY</option></select></div>
              <div><label className="font-semibold block mb-1">Ownership %</label><input type="number" min="1" max="100" value={ownForm.ownership_percentage} onChange={e => setOwnForm({ ...ownForm, ownership_percentage: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1.5" /></div>
            </div>
            <button disabled={busy} type="submit" className="px-4 py-2 bg-slate-800 hover:bg-slate-900 text-white rounded-lg font-bold">Link Ownership</button>
          </form>

          <div className="lg:col-span-2 bg-white border border-slate-200 rounded-xl p-4 shadow-sm">
            <h4 className="font-bold text-slate-800 mb-2">Customer Accounts</h4>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
              {accounts.map(a => (
                <div key={a.account_id} className="border border-slate-200 rounded-lg p-3 bg-slate-50">
                  <div className="font-mono font-bold text-blue-700">{a.account_id} {a.is_joint && <span className="ml-1 text-[10px] bg-amber-100 text-amber-800 px-1.5 py-0.5 rounded">JOINT</span>}</div>
                  <div>{a.account_type} &bull; {a.currency} &bull; {a.country} &bull; {a.account_status}</div>
                  <div className="text-[11px] text-slate-600 mt-0.5">Balance: {CURRENCY_FMT(a.current_balance, a.currency)} {a.opened_date ? `• Opened: ${String(a.opened_date).slice(0, 10)}` : ''}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: TRANSACTION STUDIO */}
      {studioTab === 'transactions' && (
        <div className="space-y-4 text-xs">
          {/* Quick Editable Network Builders */}
          <div className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm">
            <div className="font-bold text-slate-800 mb-2">Editable Transaction Pattern Builders (Populates Batch Rows Only — Real Detectors Compute All Findings)</div>
            <div className="flex flex-wrap gap-1.5">
              {[
                ['NORMAL_US', 'Normal ₹20K US Transfer'],
                ['REPEATED_US', '12x Repeated ₹20K US Transfers'],
                ['ESTABLISHED_SURGE', 'Mature History (15 Prior) + Surge'],
                ['STRUCTURING', 'Structuring (7x ₹47.5K)'],
                ['FAN_IN', 'Fan-In (5 Senders)'],
                ['FAN_OUT', 'Fan-Out (5 Recipients)'],
                ['RAPID_PASS_THROUGH', 'Rapid Pass-Through'],
                ['CIRCULAR', 'Circular (3+ Accounts)'],
                ['DORMANT', 'Dormant Activation'],
              ].map(([id, lbl]) => (
                <button key={id} type="button" onClick={() => populateTemplateBulkRows(id)} className="px-2.5 py-1 bg-slate-100 hover:bg-blue-50 border border-slate-300 rounded text-[11px] font-semibold">
                  + {lbl}
                </button>
              ))}
            </div>
          </div>

          {bulkRows.length > 0 && (
            <div className="bg-white border border-blue-200 rounded-xl p-4 shadow-sm space-y-3">
              <div className="flex items-center justify-between">
                <h4 className="font-bold text-blue-900">Staged Bulk Transactions ({bulkRows.length})</h4>
                <div className="space-x-2">
                  <button onClick={() => setBulkRows([])} className="px-3 py-1 border border-slate-300 rounded">Clear</button>
                  <button disabled={busy} onClick={handleCommitBulk} className="px-4 py-1.5 bg-blue-600 text-white rounded font-bold">Commit Batch to PostgreSQL</button>
                </div>
              </div>
              <div className="overflow-x-auto max-h-60">
                <table className="w-full text-left border-collapse text-[11px]">
                  <thead><tr className="bg-slate-100"><th className="p-1.5">From</th><th className="p-1.5">To</th><th className="p-1.5">Amount</th><th className="p-1.5">Curr</th><th className="p-1.5">Orig&rarr;Dest</th><th className="p-1.5">Channel</th><th className="p-1.5">Status</th><th className="p-1.5">Timestamp (ISO)</th></tr></thead>
                  <tbody>
                    {bulkRows.map((r, i) => (
                      <tr key={i} className="border-t border-slate-200">
                        <td className="p-1"><input value={r.from_account_id} onChange={e => { const n=[...bulkRows]; n[i].from_account_id=e.target.value; setBulkRows(n); }} className="border rounded px-1.5 py-0.5 w-28" /></td>
                        <td className="p-1"><input value={r.to_account_id} onChange={e => { const n=[...bulkRows]; n[i].to_account_id=e.target.value; setBulkRows(n); }} className="border rounded px-1.5 py-0.5 w-28" /></td>
                        <td className="p-1"><input type="number" value={r.amount} onChange={e => { const n=[...bulkRows]; n[i].amount=e.target.value; setBulkRows(n); }} className="border rounded px-1.5 py-0.5 w-20" /></td>
                        <td className="p-1"><select value={r.currency} onChange={e => { const n=[...bulkRows]; n[i].currency=e.target.value; setBulkRows(n); }} className="border rounded px-1 py-0.5">{['INR','USD','EUR','GBP','AED','SGD'].map(c => <option key={c} value={c}>{c}</option>)}</select></td>
                        <td className="p-1 flex items-center gap-1"><input value={r.origin_country} onChange={e => { const n=[...bulkRows]; n[i].origin_country=e.target.value.toUpperCase(); setBulkRows(n); }} className="border rounded px-1 py-0.5 w-10" />&rarr;<input value={r.destination_country} onChange={e => { const n=[...bulkRows]; n[i].destination_country=e.target.value.toUpperCase(); setBulkRows(n); }} className="border rounded px-1 py-0.5 w-10" /></td>
                        <td className="p-1"><input value={r.channel} onChange={e => { const n=[...bulkRows]; n[i].channel=e.target.value; setBulkRows(n); }} className="border rounded px-1.5 py-0.5 w-20" /></td>
                        <td className="p-1"><select value={r.status} onChange={e => { const n=[...bulkRows]; n[i].status=e.target.value; setBulkRows(n); }} className="border rounded px-1 py-0.5"><option>SETTLED</option><option>PENDING</option><option>FAILED</option><option>REVERSED</option></select></td>
                        <td className="p-1 font-mono"><input value={(r.timestamp || '').slice(0, 19)} onChange={e => { const n=[...bulkRows]; n[i].timestamp=e.target.value.endsWith('Z') ? e.target.value : `${e.target.value}Z`; setBulkRows(n); }} className="border rounded px-1 py-0.5 w-36" /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Single Transaction Entry */}
          <form onSubmit={handleCreateSingleTxn} className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm grid grid-cols-2 md:grid-cols-4 gap-3">
            <div className="col-span-2 md:col-span-4 font-bold text-slate-800">Single Transaction Entry</div>
            <div><label className="font-semibold block mb-0.5">Sender Account</label><input required value={txForm.from_account_id} onChange={e => setTxForm({ ...txForm, from_account_id: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1" list="studio-acc-list" placeholder={accounts[0]?.account_id || 'Account ID'} /></div>
            <div><label className="font-semibold block mb-0.5">Receiver Account / Counterparty</label><input required value={txForm.to_account_id} onChange={e => setTxForm({ ...txForm, to_account_id: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1" list="studio-acc-list" /></div>
            <div><label className="font-semibold block mb-0.5">Amount *</label><input required type="number" step="0.01" min="0.01" value={txForm.amount} onChange={e => setTxForm({ ...txForm, amount: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1" /></div>
            <div><label className="font-semibold block mb-0.5">Currency</label><select value={txForm.currency} onChange={e => setTxForm({ ...txForm, currency: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1">{['INR','USD','EUR','GBP','AED','SGD'].map(c => <option key={c}>{c}</option>)}</select></div>
            <div><label className="font-semibold block mb-0.5">Source Country</label><input value={txForm.origin_country} onChange={e => setTxForm({ ...txForm, origin_country: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1" /></div>
            <div><label className="font-semibold block mb-0.5">Destination Country</label><input value={txForm.destination_country} onChange={e => setTxForm({ ...txForm, destination_country: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1" /></div>
            <div><label className="font-semibold block mb-0.5">Timestamp</label><input type="datetime-local" value={txForm.timestamp} onChange={e => setTxForm({ ...txForm, timestamp: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1" /></div>
            <div><label className="font-semibold block mb-0.5">Status</label><select value={txForm.status} onChange={e => setTxForm({ ...txForm, status: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1"><option>SETTLED</option><option>PENDING</option><option>FAILED</option><option>REVERSED</option></select></div>
            <div><label className="font-semibold block mb-0.5">Type</label><input value={txForm.transaction_type} onChange={e => setTxForm({ ...txForm, transaction_type: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1" /></div>
            <div><label className="font-semibold block mb-0.5">Channel</label><input value={txForm.channel} onChange={e => setTxForm({ ...txForm, channel: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1" /></div>
            <div><label className="font-semibold block mb-0.5">Purpose</label><input value={txForm.purpose} onChange={e => setTxForm({ ...txForm, purpose: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1" /></div>
            <div><label className="font-semibold block mb-0.5">Reference ID (optional)</label><input value={txForm.reference_id} onChange={e => setTxForm({ ...txForm, reference_id: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1 font-mono" placeholder="e.g. UTR-2026-001" /></div>
            <div><label className="font-semibold block mb-0.5">Originator Customer ID (optional)</label><input value={txForm.sender_customer_id} onChange={e => setTxForm({ ...txForm, sender_customer_id: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1 font-mono" placeholder="Links entity identity" /></div>
            <div><label className="font-semibold block mb-0.5">Beneficiary Customer ID (optional)</label><input value={txForm.receiver_customer_id} onChange={e => setTxForm({ ...txForm, receiver_customer_id: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1 font-mono" placeholder="Links beneficiary entity" /></div>
            <div><label className="font-semibold block mb-0.5">Description / Narration</label><input value={txForm.description} onChange={e => setTxForm({ ...txForm, description: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1" placeholder="Invoice or memo details" /></div>
            <div><label className="font-semibold block mb-0.5">Documented Explanation (optional)</label><input value={txForm.documented_explanation} onChange={e => setTxForm({ ...txForm, documented_explanation: e.target.value })} className="w-full border border-slate-300 rounded px-2 py-1" placeholder="Verified KYC explanation" /></div>
            <div className="col-span-2 md:col-span-4 flex justify-end"><button disabled={busy} type="submit" className="px-6 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded font-bold">Add Transaction</button></div>
            <datalist id="studio-acc-list">{accounts.map(a => <option key={a.account_id} value={a.account_id} />)}</datalist>
          </form>

          {/* Searchable Transaction History */}
          <div className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h4 className="font-bold text-slate-800">Transaction History ({filteredTxns.length})</h4>
              <div className="flex gap-2">
                <input value={txnSearch} onChange={e => setTxnSearch(e.target.value)} placeholder="Search ID, account, purpose..." className="border border-slate-300 rounded px-2.5 py-1" />
                <select value={txnStatusFilter} onChange={e => setTxnStatusFilter(e.target.value)} className="border border-slate-300 rounded px-2 py-1">
                  <option value="">All Statuses</option>
                  <option value="SETTLED">SETTLED</option>
                  <option value="PENDING">PENDING</option>
                  <option value="FAILED">FAILED</option>
                  <option value="REVERSED">REVERSED</option>
                </select>
              </div>
            </div>
            <div className="overflow-x-auto max-h-72">
              <table className="w-full text-left border-collapse text-[11px]">
                <thead><tr className="bg-slate-100"><th className="p-2">TXN ID</th><th className="p-2">From &rarr; To</th><th className="p-2">Amount</th><th className="p-2">Corridor</th><th className="p-2">Status</th><th className="p-2">Timestamp</th><th className="p-2">Actions</th></tr></thead>
                <tbody>
                  {filteredTxns.map(t => (
                    <tr key={t.txn_id} className="border-t border-slate-200">
                      <td className="p-2 font-mono">{t.txn_id}</td>
                      <td className="p-2">{t.from_account_id || '?'} &rarr; {t.to_account_id || '?'}</td>
                      <td className="p-2 font-semibold">{editingTxnId === t.txn_id ? <input type="number" value={editTxnFields.amount} onChange={e => setEditTxnFields({ ...editTxnFields, amount: e.target.value })} className="border rounded px-1 w-24" /> : CURRENCY_FMT(t.amount, t.currency)}</td>
                      <td className="p-2">{t.origin_country}&rarr;{t.destination_country}</td>
                      <td className="p-2">{editingTxnId === t.txn_id ? <select value={editTxnFields.status} onChange={e => setEditTxnFields({ ...editTxnFields, status: e.target.value })} className="border rounded px-1"><option>SETTLED</option><option>PENDING</option><option>FAILED</option><option>REVERSED</option></select> : t.status}</td>
                      <td className="p-2 font-mono">{(t.timestamp || 'MISSING').slice(0, 19)}</td>
                      <td className="p-2 space-x-1.5">
                        {editingTxnId === t.txn_id ? (
                          <button onClick={() => handleSaveTxnEdit(t.txn_id)} className="text-emerald-700 font-bold">Save</button>
                        ) : (
                          <button onClick={() => { setEditingTxnId(t.txn_id); setEditTxnFields({ amount: t.amount, status: t.status, purpose: t.purpose || '' }); }} className="text-blue-700 font-semibold">Edit</button>
                        )}
                        {(currentRole === 'manager' || currentRole === 'admin') && (
                          <button onClick={() => handleDeleteTxn(t.txn_id)} className="text-red-600 font-semibold">Delete</button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: CSV IMPORT */}
      {studioTab === 'csv' && (
        <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-3 text-xs">
          <h3 className="font-bold text-sm text-slate-900">CSV Transaction Import with Validation &amp; Preview</h3>
          <textarea rows={7} value={csvText} onChange={e => setCsvText(e.target.value)} className="w-full font-mono text-[11px] border border-slate-300 rounded-lg p-3" />
          <div className="flex gap-2">
            <button disabled={busy} onClick={() => handleCsvAction(true)} className="px-4 py-2 bg-slate-800 text-white rounded-lg font-bold">Preview &amp; Validate CSV</button>
            {csvPreview && csvPreview.error_count === 0 && csvPreview.valid_count > 0 && (
              <button disabled={busy} onClick={() => handleCsvAction(false)} className="px-4 py-2 bg-blue-600 text-white rounded-lg font-bold">Commit {csvPreview.valid_count} Valid Rows</button>
            )}
          </div>
          {csvPreview && (
            <div className="bg-slate-50 border border-slate-200 rounded-lg p-3 space-y-2">
              <div className="font-bold">Preview Summary: {csvPreview.valid_count} valid, {csvPreview.error_count} errors (of {csvPreview.total_rows} rows)</div>
              {csvPreview.errors?.length > 0 && (
                <ul className="list-disc pl-5 text-red-700">{csvPreview.errors.map((er, idx) => <li key={idx}>Row {er.row}: {er.error}</li>)}</ul>
              )}
            </div>
          )}
        </div>
      )}

      {/* TAB 5: TIME WINDOW & RUN INVESTIGATION */}
      {studioTab === 'run' && (
        <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-4 text-xs">
          <h3 className="font-bold text-sm text-slate-900">Investigation Time-Window &amp; Execution</h3>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <label className="font-semibold block mb-1">Alert Window</label>
              <select value={timeWindow} onChange={e => setTimeWindow(e.target.value)} className="w-full border border-slate-300 rounded px-2.5 py-2">
                <option value="1h">Last 1 Hour</option>
                <option value="24h">Last 24 Hours</option>
                <option value="7d">Last 7 Days</option>
                <option value="30d">Last 30 Days</option>
                <option value="CUSTOM">Custom Date Range</option>
                <option value="ALL">All History (365 Days)</option>
              </select>
            </div>
            <div>
              <label className="font-semibold block mb-1">Historical Baseline Lookback (Days)</label>
              <select value={lookbackDays} onChange={e => setLookbackDays(Number(e.target.value))} className="w-full border border-slate-300 rounded px-2.5 py-2">
                <option value={90}>90 Days</option>
                <option value={180}>180 Days</option>
                <option value={365}>365 Days (Recommended)</option>
                <option value={730}>730 Days (2 Years)</option>
              </select>
              <div className="text-[10px] text-slate-500 mt-1">Prior history baseline is fetched strictly before the alert window (minimum 21d / 5 txns for personal maturity).</div>
            </div>
            <div>
              <label className="font-semibold block mb-1">Save Scenario Title (optional)</label>
              <input value={scenarioTitle} onChange={e => setScenarioTitle(e.target.value)} placeholder="e.g. Custom 3-Hop US Layering" className="w-full border border-slate-300 rounded px-2.5 py-2" />
            </div>
            {timeWindow === 'CUSTOM' && (
              <div className="md:col-span-3 grid grid-cols-2 gap-2">
                <div><label className="font-semibold block mb-1">Start</label><input type="datetime-local" value={customStart} onChange={e => setCustomStart(e.target.value)} className="w-full border rounded px-2 py-1.5" /></div>
                <div><label className="font-semibold block mb-1">End</label><input type="datetime-local" value={customEnd} onChange={e => setCustomEnd(e.target.value)} className="w-full border rounded px-2 py-1.5" /></div>
              </div>
            )}
          </div>
          <button disabled={busy || !selectedCustomerId} onClick={handleRunStudioInvestigation} className="px-6 py-2.5 bg-emerald-600 hover:bg-emerald-700 text-white rounded-lg font-bold text-sm">
            {busy ? 'Executing Rules + Isolation Forest + Graph...' : 'Run Genuine AML Investigation'}
          </button>

          {savedScenarios.length > 0 && (
            <div className="pt-4 border-t border-slate-200">
              <div className="font-bold text-slate-700 mb-2">Saved Custom Scenarios ({savedScenarios.length})</div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                {savedScenarios.map(s => (
                  <div key={s.scenario_id} onClick={() => loadCustomerWorkspace(s.customer_id)} className="border border-slate-200 rounded-lg p-2.5 bg-slate-50 hover:bg-blue-50 cursor-pointer">
                    <div className="font-bold">{s.title}</div>
                    <div className="text-[11px] text-slate-500">{s.customer_id} &bull; Window: {s.time_window_label}</div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}


// ─────────────────────────────────────────────────────────────
// AML RULE INTELLIGENCE & REGULATORY CATALOG VIEW
// ─────────────────────────────────────────────────────────────
function RuleIntelligenceView({ token }) {
  const [catalog, setCatalog] = useState(null);
  const [catFilter, setCatFilter] = useState('ALL');
  const [search, setSearch] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    const load = async () => {
      try {
        const res = await fetch(`${API_BASE}/rules/catalog`, { headers: { Authorization: `Bearer ${token}` } });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        setCatalog(await res.json());
      } catch (e) {
        setError(e.message);
      }
    };
    if (token) load();
  }, [token]);

  if (error) return <div className="bg-red-50 border border-red-200 text-red-700 p-4 rounded-xl text-xs">{error}</div>;
  if (!catalog) return <div className="bg-white border border-slate-200 p-8 rounded-xl text-center text-xs text-slate-500">Loading AML Rule Intelligence catalog...</div>;

  const rules = catalog.rules || [];
  const categories = ['ALL', ...new Set(rules.map(r => r.category))];
  const filtered = rules.filter(r => {
    if (catFilter !== 'ALL' && r.category !== catFilter) return false;
    if (search) {
      const q = search.toLowerCase();
      return String(r.rule_id).toLowerCase().includes(q)
        || String(r.name).toLowerCase().includes(q)
        || String(r.source || '').toLowerCase().includes(q);
    }
    return true;
  });

  const geo = catalog.jurisdiction_risk || {};
  const ifMeta = catalog.isolation_forest || {};

  return (
    <div className="space-y-6 text-xs">
      <div className="bg-gradient-to-r from-blue-700 to-blue-600 text-white rounded-2xl p-6 shadow-sm flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="text-[11px] uppercase tracking-wider text-blue-100 font-semibold">Centralized AML Rule &amp; Model Transparency</div>
          <h2 className="text-xl font-bold mt-1">AML Rule Intelligence Catalog (v{catalog.catalog_version})</h2>
          <p className="text-xs text-blue-100 mt-1">
            Jurisdiction: <strong>{catalog.jurisdiction}</strong> &bull; Effective: {catalog.effective_date} &bull; Review: {catalog.review_date} &bull; {rules.length} Active Rules
          </p>
        </div>
        <div className="bg-white/15 border border-white/25 rounded-xl px-4 py-2.5 text-right">
          <div className="text-[10px] text-blue-100 uppercase">Isolation Forest</div>
          <div className="font-mono font-bold">{ifMeta.model_version} ({(ifMeta.feature_names || []).length} features)</div>
        </div>
      </div>

      {/* Jurisdiction Risk Tiers */}
      <div className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm space-y-2">
        <div className="font-bold text-slate-900">Versioned Jurisdiction Risk Configuration ({geo.version})</div>
        <div className="text-[11px] text-slate-500">{geo.source} (Effective {geo.effective_date})</div>
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3 pt-1">
          <div className="bg-rose-50 border border-rose-200 rounded-lg p-2.5"><strong className="text-rose-800 block">FATF Black List</strong><span className="font-mono text-[11px]">{(geo.fatf_black_list || []).join(', ')}</span></div>
          <div className="bg-amber-50 border border-amber-200 rounded-lg p-2.5"><strong className="text-amber-800 block">FATF Grey List</strong><span className="font-mono text-[11px]">{(geo.fatf_grey_list || []).slice(0, 10).join(', ')}...</span></div>
          <div className="bg-orange-50 border border-orange-200 rounded-lg p-2.5"><strong className="text-orange-800 block">Offshore Corridors</strong><span className="font-mono text-[11px]">{(geo.offshore_corridors || []).slice(0, 8).join(', ')}</span></div>
          <div className="bg-emerald-50 border border-emerald-200 rounded-lg p-2.5"><strong className="text-emerald-800 block">Low-Risk Partners</strong><span className="font-mono text-[11px]">{(geo.low_risk_partners || []).slice(0, 8).join(', ')}</span></div>
        </div>
      </div>

      {/* Filters */}
      <div className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap gap-1.5">
          {categories.map(cat => (
            <button key={cat} onClick={() => setCatFilter(cat)} className={`px-2.5 py-1 rounded-lg font-semibold border ${catFilter === cat ? 'bg-blue-600 text-white border-blue-600' : 'bg-white text-slate-600 border-slate-200 hover:bg-blue-50'}`}>
              {cat}
            </button>
          ))}
        </div>
        <input value={search} onChange={e => setSearch(e.target.value)} placeholder="Search rule ID, name, source..." className="border border-slate-300 rounded-lg px-3 py-1.5 w-60" />
      </div>

      {/* Rule Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {filtered.map(r => (
          <div key={r.rule_id} className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm space-y-2">
            <div className="flex items-start justify-between gap-2">
              <div>
                <span className="font-mono font-bold text-blue-700">{r.rule_id}</span>
                <span className="ml-2 font-bold text-slate-900">{r.name}</span>
              </div>
              <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${RISK_BADGE_CLASS(r.severity)}`}>{r.severity}</span>
            </div>
            <div className="flex flex-wrap gap-1.5 text-[10px]">
              <span className="px-2 py-0.5 rounded bg-blue-50 text-blue-700 border border-blue-200 font-semibold">{r.category}</span>
              <span className="px-2 py-0.5 rounded bg-slate-100 text-slate-700 border border-slate-200 font-semibold">{r.detection_level}</span>
              <span className="px-2 py-0.5 rounded bg-sky-50 text-sky-800 border border-sky-200 font-semibold">{r.statutory_vs_configurable}</span>
            </div>
            <div className="text-[11px] text-slate-600"><strong>Regulatory Source:</strong> {r.source} ({r.source_reference})</div>
            <div className="text-[11px] text-slate-600"><strong>Required Data:</strong> <span className="font-mono">{(r.required_features || []).join(', ')}</span></div>
            {r.legitimate_explanations?.length > 0 && (
              <div className="bg-slate-50 border border-slate-200 rounded p-2 text-[11px] text-slate-600">
                <strong>Legitimate Explanations Considered:</strong> {r.legitimate_explanations.join('; ')}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}


// ─────────────────────────────────────────────────────────────
// MAIN APPLICATION ROOT
// ─────────────────────────────────────────────────────────────
function App() {
  const [token, setToken] = useState(() => {
    try { return sessionStorage.getItem('jwt_token') || ''; } catch { return ''; }
  });
  const [currentUser, setCurrentUser] = useState(() => sessionStorage.getItem('username') || 'analyst');
  const [currentRole, setCurrentRole] = useState(() => sessionStorage.getItem('role') || 'analyst');
  const [navTab, setNavTabState] = useState('dashboard');
  const [cases, setCases] = useState([]);
  const [selectedCase, setSelectedCase] = useState(null);

  const setNavTab = (tab) => {
    setNavTabState(tab);
    try { window.location.hash = tab; } catch {}
  };

  const fetchCases = async () => {
    if (!token) return;
    try {
      const res = await fetch(`${API_BASE}/cases`, { headers: { Authorization: `Bearer ${token}` } });
      if (res.ok) setCases(await res.json());
      else if (res.status === 401) handleLogout();
    } catch (err) {
      console.error('Error fetching cases:', err);
    }
  };

  useEffect(() => { if (token) fetchCases(); }, [token]);

  const handleLoginSuccess = (newToken, user, role) => {
    sessionStorage.setItem('jwt_token', newToken);
    sessionStorage.setItem('username', user);
    sessionStorage.setItem('role', role);
    setToken(newToken);
    setCurrentUser(user);
    setCurrentRole(role);
    setNavTab('dashboard');
  };

  const handleLogout = () => {
    sessionStorage.clear();
    setToken('');
    setSelectedCase(null);
  };

  const handleOpenInvestigation = (inv) => {
    fetchCases();
    setSelectedCase(inv);
    setNavTab('studio');
  };

  if (!token) return <LoginView onLoginSuccess={handleLoginSuccess} />;

  const navGroups = [
    {
      heading: 'Investigations',
      items: [
        { id: 'dashboard', label: 'Dashboard' },
        { id: 'new', label: '+ New Investigation' },
        ...(selectedCase ? [{ id: 'studio', label: 'Investigation Studio' }] : []),
      ],
    },
    {
      heading: 'Scenario & Lab',
      items: [
        { id: 'scenariostudio', label: 'AML Scenario Studio' },
        { id: 'demolab', label: 'Demonstration Lab' },
        { id: 'evaluate', label: 'Scenario Evaluation' },
      ],
    },
    {
      heading: 'Analytics & Audit',
      items: [
        { id: 'ruleintel', label: 'AML Rule Intelligence' },
        { id: 'datascience', label: 'Data Science Lab' },
        { id: 'audit', label: 'Audit Ledger' },
      ],
    },
  ];

  const activeTitle = navGroups.flatMap(g => g.items).find(i => i.id === navTab)?.label || 'AML Sentinel';

  return (
    <div className="min-h-screen flex bg-[#f4f7fb] text-slate-900">
      {/* Left White & Royal-Blue Enterprise Sidebar */}
      <aside className="hidden md:flex md:w-64 md:flex-col bg-white border-r border-slate-200 sticky top-0 h-screen">
        <div className="h-16 px-5 border-b border-slate-200 flex items-center space-x-3 cursor-pointer" onClick={() => setNavTab('dashboard')}>
          <div className="w-9 h-9 rounded-xl bg-blue-600 flex items-center justify-center text-white font-extrabold text-sm shadow-sm">AML</div>
          <div>
            <div className="font-bold text-sm text-slate-900 tracking-tight">AML Sentinel</div>
            <p className="text-[10px] text-blue-600 font-semibold uppercase tracking-wider">Enterprise Studio</p>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto px-3 py-4 space-y-5 custom-scrollbar">
          {navGroups.map(group => (
            <div key={group.heading}>
              <div className="px-3 mb-1.5 text-[10px] font-bold uppercase tracking-wider text-slate-400">{group.heading}</div>
              <div className="space-y-1">
                {group.items.map(tab => (
                  <button
                    key={tab.id}
                    onClick={() => setNavTab(tab.id)}
                    className={`w-full text-left px-3 py-2 rounded-xl text-xs font-semibold transition flex items-center justify-between ${
                      navTab === tab.id
                        ? 'bg-blue-50 text-blue-700 border border-blue-200 shadow-xs'
                        : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900 border border-transparent'
                    }`}
                  >
                    <span>{tab.label}</span>
                    {navTab === tab.id && <span className="w-1.5 h-1.5 rounded-full bg-blue-600"></span>}
                  </button>
                ))}
              </div>
            </div>
          ))}
        </div>

        <div className="p-4 border-t border-slate-200 bg-blue-50/40 text-xs">
          <div className="flex items-center justify-between">
            <div>
              <div className="font-bold text-slate-900">{currentUser}</div>
              <div className="text-[10px] text-blue-700 font-semibold uppercase">{currentRole}</div>
            </div>
            <button onClick={handleLogout} className="text-[11px] px-2.5 py-1 rounded-lg bg-white border border-slate-200 text-slate-600 hover:text-rose-600 hover:border-rose-200 font-semibold">Sign Out</button>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="bg-white/95 backdrop-blur border-b border-slate-200 sticky top-0 z-30 h-16 px-6 flex items-center justify-between">
          <div className="flex items-center space-x-3">
            <span className="text-sm font-bold text-slate-900">{activeTitle}</span>
            <span className="hidden sm:inline-flex items-center px-2.5 py-0.5 rounded-full text-[10px] font-semibold bg-blue-50 text-blue-700 border border-blue-200">
              PostgreSQL + Multi-Detector Engine
            </span>
          </div>
          {/* Mobile compact nav */}
          <div className="flex md:hidden items-center space-x-2">
            <select value={navTab} onChange={e => setNavTab(e.target.value)} className="border border-slate-300 rounded-lg px-2 py-1 text-xs bg-white">
              {navGroups.flatMap(g => g.items).map(tab => <option key={tab.id} value={tab.id}>{tab.label}</option>)}
            </select>
            <button onClick={handleLogout} className="text-xs px-2 py-1 border rounded-lg">Out</button>
          </div>
          <div className="hidden md:flex items-center space-x-3 text-xs text-slate-500">
            <span className="inline-flex items-center space-x-1.5">
              <span className="w-2 h-2 rounded-full bg-emerald-500"></span>
              <span>API Online</span>
            </span>
          </div>
        </header>

        <main className="flex-1 max-w-7xl w-full mx-auto px-6 py-6">
          {navTab === 'dashboard' && (
            <DashboardView
              cases={cases}
              onSelectCase={handleOpenInvestigation}
              onNewCaseClick={() => setNavTab('new')}
              onOpenDemoLab={() => setNavTab('demolab')}
              onOpenScenarioStudio={() => setNavTab('scenariostudio')}
            />
          )}
          {navTab === 'new' && <NewInvestigationView token={token} onInvestigationCreated={handleOpenInvestigation} />}
          {navTab === 'scenariostudio' && <ScenarioStudioView token={token} currentRole={currentRole} onOpenInvestigation={handleOpenInvestigation} />}
          {navTab === 'studio' && selectedCase && <InvestigationStudio caseData={selectedCase} onBack={() => setNavTab('dashboard')} onRefresh={fetchCases} token={token} />}
          {navTab === 'demolab' && <DemoLabView token={token} onOpenInvestigation={handleOpenInvestigation} />}
          {navTab === 'evaluate' && <EvaluationDashboardView token={token} />}
          {navTab === 'ruleintel' && <RuleIntelligenceView token={token} />}
          {navTab === 'datascience' && <DataScienceLab token={token} />}
          {navTab === 'audit' && <AuditLedgerExplorer token={token} />}
        </main>
      </div>
    </div>
  );
}

ReactDOM.createRoot(document.getElementById('root')).render(<App />);
