
import { useState, useEffect, useCallback } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import {
  Activity, ArrowUpRight, Bell, ChevronDown, ChevronRight,
  Command, Crosshair, Database, Eye, Fingerprint, Globe,
  LayoutDashboard, Lock, Menu, Network, Radar, Search,
  Shield, ShieldAlert, Terminal, X, Zap, ArrowRight
} from 'lucide-react'

import ThreatNetwork3D from './components/ThreatNetwork3D'
import { checkBackend, analyzeRisk } from './api'
import './App.css'

const testNetwork = {
  nodes: [
    { id: 'USER-001', type: 'user' },
    { id: 'SERVER-001', type: 'server' },
    { id: 'IP-001', type: 'ip_address' },
    { id: 'DOMAIN-001', type: 'domain' }
  ],
  edges: [
    { source: 'USER-001', target: 'SERVER-001', relationship: 'connected' },
    { source: 'SERVER-001', target: 'IP-001', relationship: 'suspicious' },
    { source: 'IP-001', target: 'DOMAIN-001', relationship: 'flagged' }
  ]
}

const navItems = [
  { label: 'Overview', icon: LayoutDashboard },
  { label: 'Threat Network', icon: Network },
  { label: 'Threat Detection', icon: Radar },
  { label: 'Investigations', icon: Crosshair },
  { label: 'Intelligence', icon: Fingerprint }
]

const activities = [
  ['14:42:08', 'New entity discovered', 'SERVER-031', 'normal'],
  ['14:41:52', 'Suspicious authentication', 'USER-2048', 'critical'],
  ['14:40:31', 'Traffic anomaly detected', 'SERVER-018', 'high'],
  ['14:39:17', 'Network connection mapped', 'DEVICE-391', 'normal'],
  ['14:37:44', 'Access pattern analyzed', 'ACCOUNT-112', 'medium']
]

const statusButtonStyle = {
  padding: '10px 13px',
  border: '1px solid rgba(80, 233, 155, 0.35)',
  borderRadius: '6px',
  background: 'rgba(80, 233, 155, 0.07)',
  color: '#50e99b',
  fontSize: '10px',
  fontWeight: 700,
  letterSpacing: '0.5px',
  cursor: 'pointer'
}

function formatRiskFactors(factors) {
  if (!Array.isArray(factors) || factors.length === 0) {
    return 'No significant risk factors identified.'
  }

  return factors.map((factor) => {
    if (typeof factor === 'string') return factor

    const name = factor.factor || 'Risk factor'
    const evidence = factor.evidence || ''
    const contribution = factor.score_contribution

    return `${name}${evidence ? `: ${evidence}` : ''}${
      contribution !== undefined
        ? ` (Score contribution: ${contribution})`
        : ''
    }`
  }).join('. ')
}

function getRelationshipSeverity(relationship) {
  const value = relationship.toLowerCase()

  if (
    value.includes('malicious') ||
    value.includes('suspicious') ||
    value.includes('compromised')
  ) return 'CRITICAL'

  if (
    value.includes('flagged') ||
    value.includes('unauthorized') ||
    value.includes('anomalous')
  ) return 'HIGH'

  return 'LOW'
}

function App() {
  const [activeNav, setActiveNav] = useState('Overview')
  const [selectedAlert, setSelectedAlert] = useState(null)
  const [selectedNetworkAlert, setSelectedNetworkAlert] = useState(null)

  const [alerts, setAlerts] = useState([])
  const [apiStatus, setApiStatus] = useState('CONNECTING')
  const [apiError, setApiError] = useState('')
  const [backendResults, setBackendResults] = useState([])

  const [search, setSearch] = useState('')
  const [filter, setFilter] = useState('ALL')
  const [mobileOpen, setMobileOpen] = useState(false)
  const [scanning, setScanning] = useState(false)

  const closeInvestigation = () => {
    setSelectedAlert(null)
    setSelectedNetworkAlert(null)
  }

  // Update an investigation's status.
  const updateInvestigationStatus = (newStatus) => {
    if (!selectedAlert) return

    const updatedAlert = {
      ...selectedAlert,
      status: newStatus
    }

    setAlerts((currentAlerts) => {
      const exists = currentAlerts.some(
        (alert) => alert.id === updatedAlert.id
      )

      if (exists) {
        return currentAlerts.map((alert) =>
          alert.id === updatedAlert.id ? updatedAlert : alert
        )
      }

      return [...currentAlerts, updatedAlert]
    })

    setSelectedAlert(updatedAlert)
    setSelectedNetworkAlert(updatedAlert)
  }

  const updateThreatFeed = (result) => {
    const results = result.results || []
    const backendAlerts = result.alerts || []

    setBackendResults(results)

    if (backendAlerts.length > 0) {
      const formattedAlerts = backendAlerts.map((item, index) => ({
        id: item.alert_id || `ALERT-${index + 1}`,
        name: item.title || 'Suspicious relationship detected',
        severity: (item.severity || 'MEDIUM').toUpperCase(),
        time: 'Just now',
        type: item.category || 'relationship',
        source: item.source || 'Unknown',
        target: item.target || 'Unknown',
        relationship: item.relationship || 'Unknown',
        description: Array.isArray(item.evidence)
          ? item.evidence.join('. ')
          : item.evidence || 'The backend identified a relationship requiring review.',
        recommendation: item.recommendation || 'Review this relationship and verify its legitimacy.',
        status: item.status || 'OPEN',
        score: null,
        isRelationshipAlert: true
      }))

      setAlerts(formattedAlerts)
    } else {
      const formattedResults = results.map((item) => ({
        id: item.id,
        name: `Risk assessment: ${item.id}`,
        severity: (item.risk_level || 'LOW').toUpperCase(),
        time: 'Just now',
        score: item.risk_score,
        type: item.type,
        source: item.id,
        target: '—',
        relationship: 'Entity assessment',
        description: formatRiskFactors(item.risk_factors),
        recommendation: 'Review the entity and its connected relationships.',
        status: 'ASSESSED',
        isRelationshipAlert: false
      }))

      setAlerts(formattedResults)
    }
  }

  const connectBackend = useCallback(async () => {
    try {
      setApiStatus('CONNECTING')
      setApiError('')

      await checkBackend()

      const result = await analyzeRisk(testNetwork)

      if (!result || !Array.isArray(result.results)) {
        throw new Error('Backend returned an invalid response.')
      }

      updateThreatFeed(result)
      setApiStatus('CONNECTED')
    } catch (error) {
      console.error('PHANTOM//TRACE backend error:', error)
      setApiStatus('OFFLINE')
      setApiError(error.message)
    }
  }, [])

  useEffect(() => {
    connectBackend()
  }, [connectBackend])

  const filteredAlerts = alerts.filter((alert) => {
    const searchableText = [
      alert.name,
      alert.id,
      alert.type,
      alert.source,
      alert.target
    ].join(' ').toLowerCase()

    return searchableText.includes(search.toLowerCase()) &&
      (filter === 'ALL' || alert.severity === filter)
  })

  const startScan = async () => {
    setScanning(true)

    try {
      await connectBackend()
    } finally {
      setScanning(false)
    }
  }

  const goTo = (label) => {
    setActiveNav(label)
    setMobileOpen(false)

    const ids = {
      Overview: 'overview',
      'Threat Network': 'network',
      'Threat Detection': 'threats',
      Investigations: 'investigations',
      Intelligence: 'activity'
    }

    document.getElementById(ids[label])?.scrollIntoView({
      behavior: 'smooth'
    })
  }

  const openPathInvestigation = (edge, index) => {
    const matchingAlert = alerts.find((alert) =>
      alert.isRelationshipAlert &&
      alert.source === edge.source &&
      alert.target === edge.target
    )

    const relationshipAlert = matchingAlert || {
      id: `PATH-${index + 1}`,
      name: `${edge.relationship.toUpperCase()} relationship detected`,
      severity: getRelationshipSeverity(edge.relationship),
      time: 'Network path',
      type: 'Network relationship',
      source: edge.source,
      target: edge.target,
      relationship: edge.relationship,
      description: `The network model identifies a ${edge.relationship} relationship between ${edge.source} and ${edge.target}.`,
      recommendation: 'Review both entities and verify whether this connection is expected.',
      status: 'REQUIRES_REVIEW',
      score: null,
      isRelationshipAlert: true
    }

    setSelectedAlert(relationshipAlert)
    setSelectedNetworkAlert(relationshipAlert)
  }

  const riskCounts = {
    CRITICAL: backendResults.filter(a => a.risk_level === 'CRITICAL').length,
    HIGH: backendResults.filter(a => a.risk_level === 'HIGH').length,
    MEDIUM: backendResults.filter(a => a.risk_level === 'MEDIUM').length,
    LOW: backendResults.filter(a => a.risk_level === 'LOW').length
  }

  const totalResults = backendResults.length

  return (
    <div className="app-shell">

      <aside className={`sidebar ${mobileOpen ? 'sidebar-open' : ''}`}>
        <div className="brand">
          <div className="brand-symbol">
            <Command size={22} />
          </div>

          <div className="brand-name">
            <strong>PHANTOM<span>//</span>TRACE</strong>
            <small>THREAT INTELLIGENCE</small>
          </div>

          <button className="mobile-close" onClick={() => setMobileOpen(false)}>
            <X />
          </button>
        </div>

        <div className="side-caption">COMMAND CENTER</div>

        <nav className="nav-list">
          {navItems.map(({ label, icon: Icon }) => (
            <button
              key={label}
              className={`nav-item ${activeNav === label ? 'active' : ''}`}
              onClick={() => goTo(label)}
            >
              <Icon size={17} />
              <span>{label}</span>

              {label === 'Threat Detection' && (
                <i className="nav-count">
                  {String(alerts.length).padStart(2, '0')}
                </i>
              )}
            </button>
          ))}
        </nav>

        <div className="side-caption system-caption">SYSTEM</div>

        <nav className="nav-list">
          <button className="nav-item" onClick={() => goTo('Intelligence')}>
            <Database size={17} />
            <span>Data Sources</span>
          </button>

          <button className="nav-item" onClick={() => goTo('Investigations')}>
            <Terminal size={17} />
            <span>Activity Logs</span>
          </button>
        </nav>

        <div className="sidebar-spacer" />

        <div className="sidebar-status">
          <div className="status-heading">
            <span className="pulse-dot" />
            SYSTEM STATUS
          </div>

          <strong>
            {apiStatus === 'CONNECTED'
              ? 'Backend connected'
              : apiStatus === 'CONNECTING'
                ? 'Connecting to backend'
                : 'Backend unavailable'}
          </strong>

          <div className="status-line"><i /></div>

          <small>
            {apiStatus === 'CONNECTED'
              ? 'API ONLINE'
              : apiStatus === 'CONNECTING'
                ? 'CHECKING CONNECTION'
                : 'API OFFLINE'}
          </small>
        </div>

        <div className="profile">
          <div className="profile-avatar">PT</div>
          <div>
            <strong>Security Analyst</strong>
            <small>COMMAND ACCESS</small>
          </div>
          <ChevronDown size={15} />
        </div>
      </aside>

      <main className="main-content" id="overview">

        <header className="topbar">
          <div className="topbar-left">
            <button className="mobile-menu" onClick={() => setMobileOpen(true)}>
              <Menu />
            </button>

            <span className="breadcrumb">PHANTOM<span>//</span>TRACE</span>
            <ChevronRight size={14} />
            <span className="breadcrumb-current">{activeNav}</span>
          </div>

          <div className="topbar-right">
            <div className="environment">
              <span className="pulse-dot" />
              {apiStatus === 'CONNECTED'
                ? 'BACKEND CONNECTED'
                : apiStatus === 'CONNECTING'
                  ? 'CONNECTING TO API'
                  : 'BACKEND OFFLINE'}
            </div>

            <div className="top-divider" />

            <button className="icon-button" aria-label="Notifications">
              <Bell size={17} />
              <i />
            </button>

            <div className="top-avatar">PT</div>
          </div>
        </header>

        <section className="hero">
          <div className="hero-grid" />

          <div className="hero-content">
            <motion.div
              className="hero-kicker"
              initial={{ opacity: 0, y: 12 }}
              animate={{ opacity: 1, y: 0 }}
            >
              <span className="pulse-dot" />
              SECURITY OPERATIONS CENTER
              <span className="kicker-number">/ 001</span>
            </motion.div>

            <motion.h1
              initial={{ opacity: 0, y: 22 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.7 }}
            >
              See the threat.<br />
              <span>Understand the unknown.</span>
            </motion.h1>

            <motion.p
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              transition={{ delay: 0.3 }}
            >
              A unified intelligence environment to visualize,
              detect, and investigate digital threats across
              connected networks.
            </motion.p>

            <motion.div
              className="hero-actions"
              initial={{ opacity: 0, y: 12 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ delay: 0.4 }}
            >
              <button className="primary-button" onClick={() => goTo('Threat Network')}>
                <Radar size={16} />
                Explore threat network
                <ArrowUpRight size={16} />
              </button>

              <button className="secondary-button" onClick={() => goTo('Threat Detection')}>
                View intelligence feed
                <ChevronRight size={16} />
              </button>
            </motion.div>
          </div>

          <div className="hero-visual">
            <div className="radar-outer">
              <div className="radar-ring ring-one" />
              <div className="radar-ring ring-two" />
              <div className="radar-ring ring-three" />
              <div className="radar-cross horizontal" />
              <div className="radar-cross vertical" />
              <div className="radar-sweep" />

              <div className="radar-center">
                <Shield size={27} />
              </div>

              <i className="radar-point point-one" />
              <i className="radar-point point-two" />
              <i className="radar-point point-three" />
              <i className="radar-point point-four" />
            </div>

            <div className="visual-label label-top">
              NETWORK SCAN <span>ACTIVE</span>
            </div>

            <div className="visual-label label-bottom">
              SIGNAL DETECTED <span>{alerts.length}</span>
            </div>
          </div>

          <div className="hero-bottom">
            <span>THREAT INTELLIGENCE / BACKEND ANALYSIS</span>
            <span>PT — SYSTEM 02.0</span>
          </div>
        </section>

        <section className="metrics-section">
          <div className="section-heading">
            <div>
              <span className="section-index">01 / OVERVIEW</span>
              <h2>Intelligence at a glance</h2>
            </div>

            <span className="updated-label">
              <Activity size={14} />
              {apiStatus === 'CONNECTED' ? 'BACKEND RESULTS' : 'WAITING FOR BACKEND'}
            </span>
          </div>

          <div className="metrics-grid">
            <Metric
              icon={<ShieldAlert />}
              label="ENTITIES ANALYZED"
              value={apiStatus === 'CONNECTED' ? totalResults : '--'}
              change="Backend analysis"
              note="Entities processed"
              accent="red"
            />

            <Metric
              icon={<Lock />}
              label="CRITICAL RISKS"
              value={apiStatus === 'CONNECTED' ? riskCounts.CRITICAL : '--'}
              change="Risk assessment"
              note="Critical entities"
              accent="orange"
            />

            <Metric
              icon={<Globe />}
              label="HIGH RISK ENTITIES"
              value={apiStatus === 'CONNECTED' ? riskCounts.HIGH : '--'}
              change="Risk assessment"
              note="High-risk entities"
              accent="green"
            />

            <Metric
              icon={<Network />}
              label="NETWORK NODES"
              value={apiStatus === 'CONNECTED' ? testNetwork.nodes.length : '--'}
              change="Test network"
              note="Mapped entities"
              accent="blue"
            />
          </div>
        </section>

        <section className="visual-section" id="network">
          <div className="section-heading">
            <div>
              <span className="section-index">02 / NETWORK INTELLIGENCE</span>
              <h2>See how everything connects.</h2>
            </div>

            <span className="updated-label">
              <span className="pulse-dot" />
              INTERACTIVE 3D MODEL
            </span>
          </div>

          <div className="network-card">
            <div className="card-topline">
              <div>
                <span className="card-eyebrow">VISUAL ANALYTICS / NODE RELATIONSHIPS</span>
                <h3>Global threat network</h3>
              </div>

              <div className="network-controls">
                <span>● BACKEND TEST DATA</span>
                <span>3D VIEW</span>
              </div>
            </div>

            <div className="network-canvas">
              <ThreatNetwork3D
                nodes={testNetwork.nodes}
                edges={testNetwork.edges}
                riskResults={backendResults}
                selectedEntityId={selectedNetworkAlert?.source}
                selectedRelationship={
                  selectedNetworkAlert?.isRelationshipAlert
                    ? {
                        source: selectedNetworkAlert.source,
                        target: selectedNetworkAlert.target
                      }
                    : null
                }
              />
            </div>

            <div className="network-footer">
              <div className="legend">
                <span><i className="legend-red" /> Critical</span>
                <span><i className="legend-orange" /> High risk</span>
                <span><i className="legend-blue" /> Normal</span>
              </div>

              <span className="canvas-hint">
                DRAG TO ROTATE · SCROLL TO ZOOM
              </span>
            </div>
          </div>

          <div className="path-section">
            <div className="path-heading">
              <div>
                <span className="card-eyebrow">RELATIONSHIP ANALYSIS / CONNECTION TRACE</span>
                <h3>Network investigation path</h3>
                <p>
                  Follow the connections between entities and inspect
                  relationships that may require attention.
                </p>
              </div>

              <span className="path-count">
                {testNetwork.edges.length} CONNECTIONS MAPPED
              </span>
            </div>

            <div className="path-flow">
              {testNetwork.edges.map((edge, index) => {
                const matchingAlert = alerts.find(
                  alert =>
                    alert.isRelationshipAlert &&
                    alert.source === edge.source &&
                    alert.target === edge.target
                )

                const severity = matchingAlert
                  ? matchingAlert.severity
                  : getRelationshipSeverity(edge.relationship)

                const relationshipClass = severity.toLowerCase()

                const sourceNode = testNetwork.nodes.find(
                  node => node.id === edge.source
                )

                const targetNode = testNetwork.nodes.find(
                  node => node.id === edge.target
                )

                return (
                  <div className="path-step" key={`${edge.source}-${edge.target}`}>
                    <div className="path-entity">
                      <span className="path-entity-type">
                        {sourceNode?.type?.replace('_', ' ') || 'ENTITY'}
                      </span>
                      <strong>{edge.source}</strong>
                    </div>

                    <button
                      className={`path-connection ${relationshipClass}`}
                      onClick={() => openPathInvestigation(edge, index)}
                      aria-label={`Investigate ${edge.relationship} relationship from ${edge.source} to ${edge.target}`}
                    >
                      <span className="path-relationship">
                        {edge.relationship.toUpperCase()}
                      </span>

                      <span className="path-connection-line">
                        <i />
                        <ArrowRight size={17} />
                      </span>

                      <span className={`path-risk ${relationshipClass}`}>
                        {severity}
                      </span>
                    </button>

                    <div className="path-entity">
                      <span className="path-entity-type">
                        {targetNode?.type?.replace('_', ' ') || 'ENTITY'}
                      </span>
                      <strong>{edge.target}</strong>
                    </div>
                  </div>
                )
              })}
            </div>

            <div className="path-footer">
              <span>
                <i className="path-dot normal" /> NORMAL CONNECTION
              </span>
              <span>
                <i className="path-dot critical" /> SUSPICIOUS
              </span>
              <span>
                <i className="path-dot high" /> FLAGGED
              </span>
              <small>SELECT A CONNECTION TO INVESTIGATE</small>
            </div>
          </div>
        </section>

        <section className="threat-section" id="threats">
          <div className="section-heading">
            <div>
              <span className="section-index">03 / DETECTION ENGINE</span>
              <h2>Threat intelligence feed.</h2>
            </div>

            <span className="updated-label">
              {apiStatus === 'CONNECTED'
                ? `${alerts.length} DETECTION RESULTS`
                : apiStatus === 'CONNECTING'
                  ? 'LOADING RESULTS'
                  : 'API UNAVAILABLE'}
            </span>
          </div>

          <div className="threat-layout">
            <div className="threat-table-card">
              <div className="table-toolbar">
                <div className="table-title">
                  <Activity size={17} />
                  <strong>Detected events</strong>
                </div>

                <div className="table-filters">
                  <div className="search-box">
                    <Search size={15} />
                    <input
                      value={search}
                      onChange={e => setSearch(e.target.value)}
                      placeholder="Search events..."
                    />
                  </div>

                  <select value={filter} onChange={e => setFilter(e.target.value)}>
                    <option value="ALL">All severity</option>
                    <option value="CRITICAL">Critical</option>
                    <option value="HIGH">High</option>
                    <option value="MEDIUM">Medium</option>
                    <option value="LOW">Low</option>
                  </select>
                </div>
              </div>

              <div className="table-header">
                <span>EVENT</span>
                <span>ENTITY</span>
                <span>SEVERITY</span>
                <span>DETECTED</span>
              </div>

              {apiStatus === 'CONNECTING' && (
                <div className="empty-state">
                  Connecting to PHANTOM//TRACE backend...
                </div>
              )}

              {apiStatus === 'OFFLINE' && (
                <div className="empty-state">
                  Backend unavailable: {apiError}
                </div>
              )}

              {filteredAlerts.map(alert => (
                <button
                  className="threat-row"
                  key={alert.id}
                  onClick={() => {
                    setSelectedAlert(alert)
                    setSelectedNetworkAlert(alert)
                  }}
                >
                  <strong>{alert.name}</strong>

                  <span className="entity-code">
                    {alert.source}
                    {alert.isRelationshipAlert && ` → ${alert.target}`}
                  </span>

                  <span className={`severity-badge ${alert.severity.toLowerCase()}`}>
                    {alert.severity}
                  </span>

                  <span className="time-code">{alert.time}</span>
                </button>
              ))}

              {apiStatus === 'CONNECTED' && filteredAlerts.length === 0 && (
                <div className="empty-state">
                  No matching detection results found.
                </div>
              )}

              <div className="table-bottom">
                SHOWING {filteredAlerts.length} OF {alerts.length} RESULTS
                <span>SELECT AN EVENT TO INVESTIGATE ↗</span>
              </div>
            </div>

            <div className="severity-card">
              <span className="card-eyebrow">THREAT DISTRIBUTION</span>
              <h3>Risk overview</h3>

              <div className="risk-total">
                <strong>{apiStatus === 'CONNECTED' ? totalResults : '--'}</strong>
                <span>Analyzed entities</span>
              </div>

              {[
                ['Critical', riskCounts.CRITICAL, 'critical-fill'],
                ['High', riskCounts.HIGH, 'high-fill'],
                ['Medium', riskCounts.MEDIUM, 'medium-fill'],
                ['Low', riskCounts.LOW, 'low-fill']
              ].map(([name, value, cls]) => {
                const width = totalResults
                  ? `${(value / totalResults) * 100}%`
                  : '0%'

                return (
                  <div className="risk-item" key={name}>
                    <div>
                      <span>{name}</span>
                      <strong>{apiStatus === 'CONNECTED' ? value : '--'}</strong>
                    </div>

                    <div className="risk-track">
                      <i className={cls} style={{ width }} />
                    </div>
                  </div>
                )
              })}

              <p className="demo-label">PROTOTYPE HEURISTIC RISK SCORES</p>
            </div>
          </div>
        </section>

        <section className="activity-section" id="activity">
          <div className="section-heading">
            <div>
              <span className="section-index">04 / SYSTEM TELEMETRY</span>
              <h2>Activity stream.</h2>
            </div>

            <span className="updated-label">
              <Activity size={14} />
              SIMULATED ACTIVITY
            </span>
          </div>

          <div className="activity-card">
            {activities.map(([time, event, entity, type], index) => (
              <motion.div
                className="activity-row"
                key={time}
                initial={{ opacity: 0, x: -10 }}
                whileInView={{ opacity: 1, x: 0 }}
                viewport={{ once: true }}
                transition={{ delay: index * 0.08 }}
              >
                <span className="activity-time">{time}</span>
                <span className={`activity-indicator ${type}`} />
                <strong>{event}</strong>
                <span className="activity-entity">{entity}</span>
                <ChevronRight size={15} />
              </motion.div>
            ))}
          </div>
        </section>

        <section className="response-banner" id="investigations">
          <div className="response-icon">
            <Crosshair size={24} />
          </div>

          <div>
            <span className="section-index">05 / INVESTIGATION WORKSPACE</span>
            <h2>Go beyond detection.</h2>

            <p>
              Re-run backend analysis and inspect suspicious
              relationships, connected entities, and risk evidence.
            </p>
          </div>

          <button
            className="primary-button"
            onClick={startScan}
            disabled={scanning}
          >
            <Zap size={16} />
            {scanning ? 'Analyzing network...' : 'Run risk analysis'}
            <ArrowUpRight size={16} />
          </button>
        </section>

        <footer className="footer">
          <div>
            <strong>PHANTOM<span>//</span>TRACE</strong>
            <span>CYBER THREAT INTELLIGENCE PLATFORM</span>
          </div>

          <span>
            {apiStatus === 'CONNECTED'
              ? 'BACKEND CONNECTED · SYNTHETIC TEST DATA'
              : 'BACKEND CONNECTION REQUIRED'}
          </span>
        </footer>
      </main>

      <AnimatePresence>
        {selectedAlert && (
          <motion.div
            className="modal-overlay"
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={closeInvestigation}
          >
            <motion.div
              className="detail-modal"
              initial={{ opacity: 0, y: 25, scale: 0.97 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, y: 20 }}
              onClick={e => e.stopPropagation()}
            >
              <div className="modal-top">
                <span className="section-index">
                  ENTITY INVESTIGATION / DETAILS
                </span>

                <button onClick={closeInvestigation}>
                  <X size={19} />
                </button>
              </div>

              <div className="modal-icon">
                <Fingerprint size={23} />
              </div>

              <h2>{selectedAlert.name}</h2>

              <p className="modal-subtitle">
                Backend risk assessment and relationship analysis.
              </p>

              <div className="modal-data">
                <div>
                  <span>ENTITY / SOURCE</span>
                  <strong>{selectedAlert.source}</strong>
                </div>

                <div>
                  <span>TARGET ENTITY</span>
                  <strong>{selectedAlert.target}</strong>
                </div>

                <div>
                  <span>RELATIONSHIP</span>
                  <strong>{selectedAlert.relationship}</strong>
                </div>

                <div>
                  <span>DETECTION CATEGORY</span>
                  <strong>{selectedAlert.type}</strong>
                </div>

                <div>
                  <span>SEVERITY</span>
                  <strong className={`severity-badge ${selectedAlert.severity.toLowerCase()}`}>
                    {selectedAlert.severity}
                  </strong>
                </div>

                {selectedAlert.score !== null && (
                  <div>
                    <span>RISK SCORE</span>
                    <strong>{selectedAlert.score}/100</strong>
                  </div>
                )}

                <div>
                  <span>STATUS</span>
                  <strong>{selectedAlert.status}</strong>
                </div>

                <div>
                  <span>DETECTED</span>
                  <strong>{selectedAlert.time}</strong>
                </div>
              </div>

              <div className="analysis-box">
                <span>DETECTION EVIDENCE</span>
                <p>{selectedAlert.description}</p>
              </div>

              <div className="analysis-box">
                <span>RECOMMENDED ACTION</span>
                <p>{selectedAlert.recommendation}</p>
              </div>

              <div className="analysis-box">
                <span>UPDATE INVESTIGATION STATUS</span>

                <p>
                  Current status: <strong>{selectedAlert.status}</strong>
                </p>

                <div style={{
                  display: 'flex',
                  flexWrap: 'wrap',
                  gap: '10px',
                  marginTop: '14px'
                }}>
                  <button
                    onClick={() => updateInvestigationStatus('UNDER_REVIEW')}
                    style={statusButtonStyle}
                  >
                    UNDER REVIEW
                  </button>

                  <button
                    onClick={() => updateInvestigationStatus('CONFIRMED')}
                    style={statusButtonStyle}
                  >
                    CONFIRMED
                  </button>

                  <button
                    onClick={() => updateInvestigationStatus('FALSE_POSITIVE')}
                    style={statusButtonStyle}
                  >
                    FALSE POSITIVE
                  </button>
                </div>
              </div>

              <div className="demo-warning">
                <Eye size={15} />
                SYNTHETIC TEST DATA — Prototype heuristic result, not a confirmed live threat.
              </div>

              <button
                className="primary-button modal-button"
                onClick={closeInvestigation}
              >
                Close investigation
                <X size={15} />
              </button>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  )
}

function Metric({ icon, label, value, change, note, accent }) {
  return (
    <motion.div
      className="metric-card"
      whileHover={{ y: -4 }}
      transition={{ duration: 0.2 }}
    >
      <div className="metric-top">
        <span>{label}</span>
        <i className={`metric-icon ${accent}`}>{icon}</i>
      </div>

      <strong className="metric-value">{value}</strong>

      <div className="metric-bottom">
        <span className="metric-change">{change}</span>
        <span>{note}</span>
      </div>
    </motion.div>
  )
}

export default App
