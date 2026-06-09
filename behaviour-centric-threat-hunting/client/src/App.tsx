import { useEffect, useState, useRef } from 'react';
import './threat-lab.css';
import {
  ShieldAlert,
  LayoutDashboard,
  Activity,
  PcCase,
  Network,
  Settings,
  Search,
  Bell,
  Users,
  Database,
  AlertTriangle,
  ShieldCheck,
  Server,
  Globe,
  Info,
  Clock,
  Terminal,
  Wifi,
  Zap,
  Mail,
  Locate,
  Flame,
  BrainCircuit,
  Workflow,
  ShieldQuestion,
  Play,
  RotateCcw,
  Fingerprint,
  HardDrive,
  FolderDown,
  LineChart
} from 'lucide-react';
import { Line, Doughnut, Bar } from 'react-chartjs-2';
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  BarElement,
  Title,
  Tooltip,
  Legend,
  ArcElement,
  Filler
} from 'chart.js';
import axios from 'axios';
import { io } from 'socket.io-client';

ChartJS.register(
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  BarElement,
  Title,
  Tooltip,
  Legend,
  ArcElement,
  Filler
);

interface Anomaly {
  _id: string;
  title: string;
  subtitle: string;
  severity: string;
  time: string;
  details?: string;
  category?: string;
  riskScore?: number;
}

interface Endpoint {
  _id: string;
  name: string;
  ip: string;
  status: string;
  health: number;
}

interface NetworkLog {
  _id?: string;
  source: string;
  destination: string;
  protocol: string;
  size: string;
  riskScore: number;
  timestamp: string;
}

interface EmailLog {
  _id?: string;
  user: string;
  action: string;
  location: string;
  riskScore: number;
  details: string;
  timestamp: string;
}

function App() {
  const [activeTab, setActiveTab] = useState('Dashboard');
  const [anomalies, setAnomalies] = useState<Anomaly[]>([]);
  const [endpoints, setEndpoints] = useState<Endpoint[]>([]);
  const [networkLogs, setNetworkLogs] = useState<NetworkLog[]>([]);
  const [emailLogs, setEmailLogs] = useState<EmailLog[]>([]);
  const [selectedAnomaly, setSelectedAnomaly] = useState<Anomaly | null>(null);
  const [isLive, setIsLive] = useState(false);
  const [threatLevel, setThreatLevel] = useState(2); // 1 = Low, 2 = Medium, 3 = High

  // Dataset State
  const [kaggleData, setKaggleData] = useState<any[]>([]);
  const [kaggleLoading, setKaggleLoading] = useState(false);
  const [kaggleMessage, setKaggleMessage] = useState('');

  // Attack Lab State
  const [isAttackActive, setIsAttackActive] = useState(false);
  const [attackTime, setAttackTime] = useState(0);

  const socketRef = useRef<any>(null);

  // Containment State
  const [containmentStatus, setContainmentStatus] = useState<{ [key: string]: string }>({});

  const handleContainment = (actionName: string) => {
    setContainmentStatus(prev => ({ ...prev, [actionName]: 'executing' }));
    setTimeout(() => {
      setContainmentStatus(prev => ({ ...prev, [actionName]: 'success' }));
      // Automatically shut down the active Kaggle incident simulation upon successful AI containment execution
      setIsAttackActive(false);
    }, 1500 + Math.random() * 1000);
  };

  // Attack Timer Effect
  useEffect(() => {
    let interval: any;
    if (isAttackActive) {
      interval = setInterval(() => {
        setAttackTime(prev => prev + 1);
      }, 1000);
    } else {
      clearInterval(interval);
    }
    return () => clearInterval(interval);
  }, [isAttackActive]);

  const formatTime = (seconds: number) => {
    const h = Math.floor(seconds / 3600).toString().padStart(2, '0');
    const m = Math.floor((seconds % 3600) / 60).toString().padStart(2, '0');
    const s = (seconds % 60).toString().padStart(2, '0');
    return `${h}:${m}:${s}`;
  };

  useEffect(() => {
    const API_BASE = `http://${window.location.hostname}:5000`;

    // Initial Fetch
    const fetchData = async () => {
      try {
        const [anomRes, endRes, netRes, emailRes, kaggleRes] = await Promise.all([
          axios.get(`${API_BASE}/api/anomalies`),
          axios.get(`${API_BASE}/api/endpoints`),
          axios.get(`${API_BASE}/api/network-logs`),
          axios.get(`${API_BASE}/api/email-logs`),
          axios.get(`${API_BASE}/api/kaggle/data`).catch(() => ({ data: [] }))
        ]);
        setAnomalies(anomRes.data);
        setEndpoints(endRes.data);
        setNetworkLogs(netRes.data);
        setEmailLogs(emailRes.data);
        setKaggleData(kaggleRes.data);
      } catch (error) {
        console.error("Error fetching data", error);
      }
    };
    fetchData();

    // Setup Socket
    const socket = io(API_BASE);
    socketRef.current = socket;

    socket.on('connect', () => setIsLive(true));
    socket.on('disconnect', () => setIsLive(false));

    socket.on('new_network_log', (log: NetworkLog) => {
      setNetworkLogs(prev => [log, ...prev].slice(0, 20));
    });

    socket.on('new_email_log', (log: EmailLog) => {
      setEmailLogs(prev => [log, ...prev].slice(0, 15));
    });

    socket.on('new_anomaly', (anomaly: Anomaly) => {
      setAnomalies(prev => [anomaly, ...prev]);
      // Play alert sound
      const audio = new Audio('https://assets.mixkit.co/active_storage/sfx/2869/2869-preview.mp3');
      audio.play().catch(() => { });
    });

    return () => {
      socket.disconnect();
    };
  }, []);

  const getScoreColor = (score: number) => {
    if (score <= 20) return '#01B574'; // Low (Password etc)
    if (score <= 50) return '#FFB547'; // Med (Email id etc)
    if (score <= 90) return '#EE5D50'; // High (Malware/Proxy)
    return '#701A1A'; // Critical (Exfil)
  };

  const getScoreLabel = (score: number) => {
    if (score <= 20) return 'LOW';
    if (score <= 50) return 'MED';
    if (score <= 90) return 'HIGH';
    return 'CRIT';
  };

  const lineData = {
    labels: ['00:00', '04:00', '08:00', '12:00', '16:00', '20:00', '24:00'],
    datasets: [
      {
        label: 'Normal Baseline',
        data: [30, 25, 60, 80, 75, 55, 40],
        borderColor: '#A3AED0',
        borderDash: [5, 5],
        fill: false,
        tension: 0.4
      },
      {
        label: 'Current Activity',
        data: [32, 28, 65, 85, 120, 95, 45],
        borderColor: '#0047FF',
        backgroundColor: 'rgba(0, 71, 255, 0.1)',
        fill: true,
        tension: 0.4
      }
    ]
  };

  const renderDashboard = () => (
    <div className="dashboard-grid">
      <div className="card stat-card">
        <div className="stat-icon blue"><Users /></div>
        <div>
          <div style={{ color: '#A3AED0', fontSize: 13 }}>Active Users</div>
          <div style={{ fontSize: 22, fontWeight: 700 }}>1,284</div>
        </div>
      </div>
      <div className="card stat-card">
        <div className="stat-icon blue"><Mail /></div>
        <div>
          <div style={{ color: '#A3AED0', fontSize: 13 }}>Email Events</div>
          <div style={{ fontSize: 22, fontWeight: 700 }}>{emailLogs.length * 42}</div>
        </div>
      </div>
      <div className="card stat-card">
        <div className="stat-icon red"><AlertTriangle /></div>
        <div>
          <div style={{ color: '#A3AED0', fontSize: 13 }}>Live Anomalies</div>
          <div style={{ fontSize: 22, fontWeight: 700 }}>{anomalies.length}</div>
        </div>
      </div>
      <div className="card stat-card">
        <div className="stat-icon green" style={{ background: '#E6F9F1', color: '#01B574' }}><ShieldCheck /></div>
        <div>
          <div style={{ color: '#A3AED0', fontSize: 13 }}>Global Health</div>
          <div style={{ fontSize: 22, fontWeight: 700 }}>98.4%</div>
        </div>
      </div>

      <div className="card wide">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <h3 style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <Zap size={18} color="#0047FF" /> Behavioural Intelligence Stream
          </h3>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <div style={{ width: 8, height: 8, background: isLive ? '#01B574' : '#EE5D50', borderRadius: '50%' }}></div>
            <span style={{ fontSize: 12, fontWeight: 700 }}>{isLive ? 'LIVE' : 'RECONNECTING'}</span>
          </div>
        </div>
        <div className="chart-container">
          <Line data={lineData} options={{ maintainAspectRatio: false }} />
        </div>
      </div>

      <div className="card">
        <h3>Risk Distribution (0-100)</h3>
        <div className="chart-container">
          <Doughnut data={{
            labels: ['0-20 (Auth)', '21-50 (Email)', '51-90 (Malware)', '91-100 (Exfil)'],
            datasets: [{
              data: [
                anomalies.filter(a => (a.riskScore || 0) <= 20).length || 5,
                anomalies.filter(a => (a.riskScore || 0) > 20 && (a.riskScore || 0) <= 50).length || 3,
                anomalies.filter(a => (a.riskScore || 0) > 50 && (a.riskScore || 0) <= 90).length || 2,
                anomalies.filter(a => (a.riskScore || 0) > 90).length || 1
              ],
              backgroundColor: ['#01B574', '#FFB547', '#EE5D50', '#701A1A'],
              borderWidth: 0
            }]
          }} options={{ cutout: '75%', maintainAspectRatio: false }} />
        </div>
      </div>

      <div className="card wide">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
          <h3>Critical Behavioural Alerts</h3>
          <span style={{ fontSize: 11, background: '#FFF5F4', color: '#EE5D50', padding: '4px 10px', borderRadius: '20px', fontWeight: 700 }}>
            AUTO-MONITORING
          </span>
        </div>
        <div style={{ maxHeight: '300px', overflowY: 'auto' }}>
          {anomalies.map((alert, idx) => (
            <div key={idx} className={`alert-item`} onClick={() => setSelectedAnomaly(alert)} style={{ cursor: 'pointer', borderLeft: `6px solid ${getScoreColor(alert.riskScore || 0)}` }}>
              <div className="alert-content">
                <div className="alert-title">{alert.title}</div>
                <div className="alert-subtitle">{alert.subtitle}</div>
              </div>
              <div style={{ textAlign: 'right' }}>
                <div style={{ fontSize: 14, fontWeight: 800, color: getScoreColor(alert.riskScore || 0) }}>
                  {alert.riskScore || '--'}
                </div>
                <div style={{ fontSize: 10, color: '#A3AED0' }}>{new Date(alert.time).toLocaleTimeString()}</div>
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="card">
        <h3>Recent Email Intel</h3>
        <div style={{ marginTop: 15 }}>
          {emailLogs.slice(0, 5).map((log, idx) => (
            <div key={idx} style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 12, fontSize: 11 }}>
              <span style={{ fontWeight: 600 }}>{log.user.split('@')[0]}</span>
              <span style={{ color: getScoreColor(log.riskScore), fontWeight: 700 }}>{log.riskScore}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );

  const renderEmailIntel = () => (
    <div className="dashboard-grid">
      <div className="card full-width">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
          <h2>Organizational Security Intelligence (Microsoft Kaggle Dataset)</h2>
          <div style={{ padding: '8px 15px', background: '#FFF5F4', color: '#EE5D50', borderRadius: '20px', fontSize: 12, fontWeight: 700, display: 'flex', alignItems: 'center', gap: 8 }}>
            <ShieldAlert size={14} /> CONTINUOUS AI KAGGLE INGESTION
          </div>
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: '1.5fr 1fr 1fr 1.5fr 120px', gap: 10, background: '#F4F7FE', padding: '15px', borderRadius: '12px', marginBottom: 15, fontWeight: 700, fontSize: 12, color: '#A3AED0' }}>
          <div>INCIDENT ID</div><div>CATEGORY</div><div>SEVERITY</div><div>RESOLUTION</div><div>SUSPICION</div>
        </div>
        <div style={{ maxHeight: '600px', overflowY: 'auto' }}>
          {kaggleData && kaggleData.length > 0 ? kaggleData.slice(0, 100).map((log, idx) => {
            let severityColor = '#01B574';
            if (log.Severity === 'Medium') severityColor = '#FFB547';
            if (log.Severity === 'High') severityColor = '#EE5D50';
            if (log.Severity === 'Critical') severityColor = '#701A1A';

            return (
              <div key={idx} style={{ display: 'grid', gridTemplateColumns: '1.5fr 1fr 1fr 1.5fr 120px', gap: 10, padding: '15px', borderBottom: '1px solid #F4F7FE', fontSize: 13, background: idx === 0 ? '#E6F9F1' : 'transparent', transition: 'all 0.4s ease' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontFamily: 'monospace' }}><Database size={14} color="#707EAE" /> {log.IncidentId?.substring(0, 18) || log._id.substring(0, 18)}...</div>
                <div style={{ fontWeight: 600 }}>{log.Category || 'Malware Telemetry'}</div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 5, color: severityColor, fontWeight: 'bold' }}><Locate size={12} color={severityColor} /> {log.Severity || 'Low'}</div>
                <div style={{ color: log.Resolution === 'True Positive' ? '#EE5D50' : '#01B574', fontWeight: 600 }}>{log.Resolution || 'Pending'}</div>
                <div style={{ color: severityColor, fontWeight: 800, textAlign: 'center', background: 'rgba(0,0,0,0.03)', borderRadius: '8px' }}>
                  {log.SuspicionLevel || 'N/A'}
                </div>
              </div>
            );
          }) : (
            <div style={{ textAlign: 'center', padding: '40px', color: '#A3AED0' }}>
              No Microsoft Kaggle Dataset found. Go to the "MS Predictions" tab to initialize the Kaggle stream!
            </div>
          )}
        </div>
      </div>
    </div>
  );

  const renderThreatLab = () => (
    <div className="threat-lab-container">
      {/* Dynamic Header Section utilizing upper space */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 30, borderBottom: '1px solid rgba(255,255,255,0.1)', paddingBottom: 25 }}>
        <div>
          <h1 style={{ display: 'flex', alignItems: 'center', gap: 15, margin: '0 0 10px 0', fontSize: '32px' }} className="neon-text-red">
            <Flame size={36} /> Advanced Threat Lab
          </h1>
          <p style={{ margin: 0, color: '#94A3B8', fontSize: 15, display: 'flex', alignItems: 'center', gap: 8 }}>
            <Server size={16} /> Sandbox Environment: <span style={{ color: '#E2E8F0', fontWeight: 'bold' }}>
              {kaggleData && kaggleData.length > 0 ? `Kaggle Incident: ${kaggleData[0].IncidentId?.substring(0, 8) || kaggleData[0]._id.substring(0, 8)} (Microsoft GUIDE)` : 'APT-28 (Fancy Bear)'}
            </span> • Status: <span style={{ color: isAttackActive ? '#F87171' : '#10B981' }}>{isAttackActive ? 'Active Incident Stream' : 'Standby'}</span>
          </p>
        </div>
        <div style={{ display: 'flex', gap: 15 }}>
          <button className="glow-btn" onClick={() => { setIsAttackActive(false); setAttackTime(0); setContainmentStatus({}); }} style={{ background: 'rgba(255,255,255,0.05)', boxShadow: 'none', border: '1px solid rgba(255,255,255,0.1)' }}>
            <RotateCcw size={16} /> Reset Environment
          </button>
          {!isAttackActive ? (
            <button className="glow-btn glow-btn-red" onClick={() => setIsAttackActive(true)} style={{ padding: '14px 28px', fontSize: 16 }}>
              <Play size={18} fill="currentColor" /> Initialize Attack
            </button>
          ) : (
            <button className="glow-btn" onClick={() => setIsAttackActive(false)} style={{ padding: '14px 28px', fontSize: 16, background: 'linear-gradient(135deg, #10B981, #047857)', boxShadow: '0 0 15px rgba(16, 185, 129, 0.4)' }}>
              Contain Threat
            </button>
          )}
        </div>
      </div>

      {/* Top Space Utilization: High-Level Stats */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '24px', marginBottom: '30px' }}>
        <div className="glass-card stat-card-cyber" style={{ borderTop: '4px solid #38BDF8' }}>
          <div className="stat-label">TIME ELAPSED</div>
          <div className="stat-value neon-text-blue" style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <Clock size={24} /> {formatTime(attackTime)}
          </div>
        </div>
        <div className="glass-card stat-card-cyber" style={{ borderTop: '4px solid #F87171' }}>
          <div className="stat-label">INFECTED NODES</div>
          <div className="stat-value neon-text-red" style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <Network size={24} /> {isAttackActive ? Math.floor(attackTime / 15) + 3 : 0} Systems
          </div>
        </div>
        <div className="glass-card stat-card-cyber" style={{ borderTop: '4px solid #F59E0B' }}>
          <div className="stat-label">DATA EXFILTRATED</div>
          <div className="stat-value" style={{ color: '#F59E0B', textShadow: '0 0 10px rgba(245, 158, 11, 0.5)', display: 'flex', alignItems: 'center', gap: 10 }}>
            <Activity size={24} /> {isAttackActive ? (84.2 + (attackTime * 2.5)).toFixed(1) : '0.0'} MB
          </div>
        </div>
        <div className="glass-card stat-card-cyber" style={{ borderTop: '4px solid #10B981' }}>
          <div className="stat-label">AI CONFIDENCE SCORE</div>
          <div className="stat-value" style={{ color: '#10B981', textShadow: '0 0 10px rgba(16, 185, 129, 0.5)', display: 'flex', alignItems: 'center', gap: 10 }}>
            <BrainCircuit size={24} /> {isAttackActive ? '98.5%' : '100%'}
          </div>
        </div>
      </div>

      <div className="cyber-grid" style={{ marginBottom: 30 }}>
        <div className="glass-card wide">
          <h3 style={{ margin: '0 0 20px 0', color: '#E2E8F0', display: 'flex', alignItems: 'center', gap: 10 }}>
            <Activity className="neon-text-red" /> Kill-Chain Progression
          </h3>
          <div className="kill-chain-visualizer-dark" style={{ marginTop: 10 }}>
            {[
              { stage: 'Reconnaissance', icon: Globe, status: 'completed', desc: 'Port Scan & OSINT' },
              { stage: 'Weaponization', icon: Zap, status: 'completed', desc: 'Payload Generation' },
              { stage: 'Delivery', icon: ShieldAlert, status: 'active', desc: 'Spear-Phishing Exec' },
              { stage: 'Lateral Movement', icon: Network, status: 'pending', desc: 'SMB Brute Force' },
              { stage: 'Exfiltration', icon: Activity, status: 'pending', desc: 'Data via DNS' }
            ].map((step, i) => (
              <div key={i} className={`kc-step-dark ${step.status}`}>
                <div className="kc-icon-dark"><step.icon size={24} /></div>
                <div className="kc-label-dark">{step.stage}</div>
                <div className="kc-desc-dark">{step.desc}</div>
                {i < 4 && <div className="kc-connector-dark"></div>}
              </div>
            ))}
          </div>
        </div>

        <div className="glass-card">
          <h3 style={{ margin: '0 0 20px 0', display: 'flex', alignItems: 'center', gap: 10, color: '#E2E8F0' }}>
            <BrainCircuit className="neon-text-blue" />
            AI Containment
          </h3>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {[
              { name: 'Isolate Endpoint Node', icon: ShieldQuestion, color: '#38BDF8' },
              { name: 'Revoke User Tokens', icon: Fingerprint, color: '#F87171' },
              { name: 'Block Subnet Range', icon: Globe, color: '#F59E0B' },
              { name: 'Terminate Process Tree', icon: Workflow, color: '#10B981' }
            ].map((action, i) => (
              <button
                key={i}
                className="playbook-btn"
                onClick={() => handleContainment(action.name)}
                disabled={containmentStatus[action.name] === 'executing' || containmentStatus[action.name] === 'success'}
                style={{
                  cursor: (containmentStatus[action.name]) ? 'not-allowed' : 'pointer',
                  opacity: containmentStatus[action.name] === 'success' ? 0.7 : 1,
                  display: 'flex', justifyContent: 'space-between', alignItems: 'center'
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <div style={{ color: action.color, display: 'flex', alignItems: 'center' }}><action.icon size={20} /></div>
                  {action.name}
                </div>
                {containmentStatus[action.name] === 'executing' && <span style={{ color: '#F59E0B', fontSize: 13, fontWeight: 'bold', animation: 'pulse 1.5s infinite' }}>Executing...</span>}
                {containmentStatus[action.name] === 'success' && <div style={{ background: 'rgba(16, 185, 129, 0.2)', color: '#10B981', padding: '2px 8px', borderRadius: '12px', fontSize: 12, fontWeight: 'bold' }}>contained</div>}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="cyber-grid">
        <div className="glass-card wide">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
            <h3 style={{ margin: 0, color: '#E2E8F0', display: 'flex', alignItems: 'center', gap: 8 }}>
              <Terminal size={20} className="neon-text-blue" /> Live Investigation Terminal
            </h3>
            <div style={{ display: 'flex', gap: 5 }}>
              <div className="terminal-dot dot-red"></div>
              <div className="terminal-dot dot-yellow"></div>
              <div className="terminal-dot dot-green"></div>
            </div>
          </div>
          <div className="terminal-window">
            <div className="terminal-line">
              <span style={{ color: '#64748B' }}>[SYSTEM]</span>
              <span style={{ color: '#10B981' }}>Initializing behavioral deep-scan protocol... DONE</span>
            </div>
            <div className="terminal-line" style={{ animationDelay: '0.5s', opacity: 0 }}>
              <span style={{ color: '#64748B' }}>[18:04:12]</span>
              <span style={{ color: '#F59E0B' }}>WARNING: Unusual SSH keys accessed on DB-SRV-01</span>
            </div>
            <div className="terminal-line" style={{ animationDelay: '1.2s', opacity: 0 }}>
              <span style={{ color: '#64748B' }}>[18:05:45]</span>
              <span style={{ color: '#E2E8F0' }}>ALERT: Process "svchost.exe" spawned "powershell.exe" (obfuscated args)</span>
            </div>
            <div className="terminal-line" style={{ animationDelay: '2.0s', opacity: 0 }}>
              <span style={{ color: '#64748B' }}>[18:06:10]</span>
              <span className="neon-text-red" style={{ fontWeight: 'bold' }}>CRITICAL MEMORY SCAN: Mimikatz signature matched [PID: 4920]</span>
            </div>
            <div className="terminal-line" style={{ animationDelay: '3.0s', opacity: 0 }}>
              <span style={{ color: '#64748B' }}>[18:07:02]</span>
              <span style={{ color: '#38BDF8' }} className="blink-text">Tracing anomalous outbound traffic on port 4444..._</span>
            </div>
          </div>
        </div>

        <div className="glass-card" style={{ display: 'flex', flexDirection: 'column' }}>
          <h3 style={{ margin: '0 0 20px 0', display: 'flex', alignItems: 'center', gap: 10, color: '#E2E8F0' }}>
            <HardDrive className="neon-text-blue" />
            Forensic Evidence
          </h3>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 15, flex: 1 }}>
            <div className="forensic-glass">
              <div className="forensic-icon-glow">MS</div>
              <div>
                <div style={{ fontSize: 14, fontWeight: 'bold', color: '#E2E8F0' }}>lsass_dump.bin</div>
                <div style={{ fontSize: 12, color: '#94A3B8' }}>4.2 GB • Memory Snapshot</div>
              </div>
            </div>
            <div className="forensic-glass">
              <div className="forensic-icon-glow">PC</div>
              <div>
                <div style={{ fontSize: 14, fontWeight: 'bold', color: '#E2E8F0' }}>dns_exfil.pcap</div>
                <div style={{ fontSize: 12, color: '#94A3B8' }}>128 MB • Packet Capture</div>
              </div>
            </div>
            <div className="forensic-glass" style={{ border: '1px solid rgba(239, 68, 68, 0.3)', background: 'rgba(239, 68, 68, 0.05)' }}>
              <div className="forensic-icon-glow" style={{ color: '#F87171', borderColor: 'rgba(248, 113, 113, 0.3)', background: 'rgba(248, 113, 113, 0.1)', boxShadow: '0 0 10px rgba(248, 113, 113, 0.2)' }}>SH</div>
              <div>
                <div style={{ fontSize: 14, fontWeight: 'bold', color: '#F87171' }}>payload.ps1</div>
                <div style={{ fontSize: 12, color: '#94A3B8' }}>Obfuscated Script</div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );

  const importKaggleData = async () => {
    setKaggleLoading(true);
    setKaggleMessage('Starting stream ingestion. Please wait...');
    try {
      const API_BASE = `http://${window.location.hostname}:5000`;
      const res = await axios.post(`${API_BASE}/api/kaggle/seed`);
      setKaggleMessage(res.data.message);
      if (res.data.success) {
        const dataRes = await axios.get(`${API_BASE}/api/kaggle/data`);
        setKaggleData(dataRes.data);
      }
    } catch (error: any) {
      setKaggleMessage(error.response?.data?.message || 'Failed to seed dataset. Make sure you downloaded it from Kaggle and placed it at "server/data/GUIDE_Train.csv".');
    }
    setKaggleLoading(false);
  };

  const renderKaggleDataset = () => (
    <div className="threat-lab-container">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 30, borderBottom: '1px solid rgba(255,255,255,0.1)', paddingBottom: 25 }}>
        <div>
          <h1 style={{ display: 'flex', alignItems: 'center', gap: 15, margin: '0 0 10px 0', fontSize: '32px' }} className="neon-text-blue">
            <LineChart size={36} /> Microsoft Security Incident Prediction
          </h1>
          <p style={{ margin: 0, color: '#94A3B8', fontSize: 15 }}>
            Integrate Kaggle's <span style={{ color: '#E2E8F0', fontWeight: 'bold' }}>"GUIDE Dataset"</span> directly into our UI.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 15 }}>
          <button className="glow-btn" onClick={importKaggleData} disabled={kaggleLoading}>
            <FolderDown size={18} fill="currentColor" /> {kaggleLoading ? 'Ingesting Dataset...' : 'Start Dataset Ingestion'}
          </button>
        </div>
      </div>

      {kaggleMessage && (
        <div style={{ background: kaggleMessage.includes('Successfully') ? 'rgba(16, 185, 129, 0.1)' : 'rgba(239, 68, 68, 0.1)', color: kaggleMessage.includes('Successfully') ? '#10B981' : '#F87171', padding: '15px 25px', borderRadius: '12px', border: kaggleMessage.includes('Successfully') ? '1px solid rgba(16, 185, 129, 0.3)' : '1px solid rgba(239, 68, 68, 0.3)', marginBottom: '30px', fontWeight: 'bold', display: 'flex', alignItems: 'center', gap: 10 }}>
          <Info size={18} /> {kaggleMessage}
        </div>
      )}

      <div className="glass-card full-width">
        <h3 style={{ margin: '0 0 20px 0', color: '#E2E8F0', display: 'flex', alignItems: 'center', gap: 10 }}>
          <Database className="neon-text-blue" /> Live Predictor Table (Sampled Data Logs)
        </h3>

        {kaggleData && kaggleData.length > 0 ? (
          <div style={{ overflowX: 'auto', background: 'rgba(0,0,0,0.3)', borderRadius: '12px', border: '1px solid rgba(255,255,255,0.05)' }}>
            <table style={{ minWidth: '100%', borderCollapse: 'collapse', textAlign: 'left', color: '#E2E8F0' }}>
              <thead>
                <tr style={{ borderBottom: '1px solid rgba(255,255,255,0.1)', background: 'rgba(255,255,255,0.02)' }}>
                  <th style={{ padding: '15px 20px', color: '#94A3B8' }}>IncidentId</th>
                  <th style={{ padding: '15px 20px', color: '#94A3B8' }}>SuspicionLevel</th>
                  <th style={{ padding: '15px 20px', color: '#94A3B8' }}>Severity</th>
                  <th style={{ padding: '15px 20px', color: '#94A3B8' }}>Category</th>
                  <th style={{ padding: '15px 20px', color: '#94A3B8' }}>Resolution</th>
                </tr>
              </thead>
              <tbody>
                {kaggleData.slice(0, 50).map((row, idx) => (
                  <tr key={idx} style={{ borderBottom: '1px solid rgba(255,255,255,0.05)', backgroundColor: idx % 2 === 0 ? 'transparent' : 'rgba(255,255,255,0.01)' }}>
                    <td style={{ padding: '15px 20px', fontFamily: 'monospace' }}>{row.IncidentId?.substring(0, 16) || row._id.substring(0, 16)}...</td>
                    <td style={{ padding: '15px 20px' }}>{row.SuspicionLevel || 'N/A'}</td>
                    <td style={{ padding: '15px 20px' }}>{row.Severity || 'N/A'}</td>
                    <td style={{ padding: '15px 20px' }}>{row.Category || 'N/A'}</td>
                    <td style={{ padding: '15px 20px', color: row.Resolution === 'True Positive' ? '#F87171' : (row.Resolution === 'False Positive' ? '#10B981' : '#E2E8F0'), fontWeight: 'bold' }}>
                      {row.Resolution || 'N/A'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div style={{ textAlign: 'center', padding: '50px', background: 'rgba(0,0,0,0.3)', borderRadius: '12px', border: '1px solid rgba(255,255,255,0.05)' }}>
            <FolderDown size={48} color="rgba(255,255,255,0.1)" style={{ marginBottom: 15 }} />
            <p style={{ margin: 0, color: '#94A3B8' }}>Database is currently empty.</p>
            <br />
            <p style={{ margin: 0, color: '#94A3B8' }}>1. Download the GUIDE dataset from Kaggle.</p>
            <p style={{ margin: 0, color: '#94A3B8' }}>2. Extract and place <span style={{ color: '#E2E8F0', fontFamily: 'monospace' }}>GUIDE_Train.csv</span> inside <span style={{ color: '#E2E8F0', fontFamily: 'monospace' }}>server/data/GUIDE_Train.csv</span>.</p>
            <p style={{ margin: 0, color: '#94A3B8' }}>3. Click <span style={{ color: '#fff', fontWeight: 'bold' }}>"Start Dataset Ingestion"</span> above.</p>
          </div>
        )}
      </div>
    </div>
  );

  return (
    <div className="app-container">
      <aside className="sidebar">
        <div className="logo">
          <ShieldAlert size={30} strokeWidth={2.5} />
          <span>GuardianAI</span>
        </div>
        <nav className="nav">
          {[
            { id: 'Dashboard', icon: LayoutDashboard },
            { id: 'MS Intel', icon: Database },
            { id: 'Threat Lab', icon: Flame },
            { id: 'MS Predictions', icon: LineChart },
            { id: 'Network', icon: Network },
            { id: 'Endpoints', icon: PcCase }
          ].map(tab => (
            <div key={tab.id} className={`nav-item ${activeTab === tab.id ? 'active' : ''}`} onClick={() => setActiveTab(tab.id)}>
              <tab.icon size={20} />
              <span>{tab.id}</span>
            </div>
          ))}
        </nav>
        <div style={{ marginTop: 'auto', background: isLive ? '#E6F9F1' : '#FFF5F4', padding: '15px', borderRadius: '12px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12, color: isLive ? '#01B574' : '#EE5D50', fontWeight: 700 }}>
            <div className={isLive ? 'pulse-green' : ''} style={{ width: 8, height: 8, background: isLive ? '#01B574' : '#EE5D50', borderRadius: '50%' }}></div>
            {isLive ? 'PROTECTION ACTIVE' : 'CONNECTION LOST'}
          </div>
        </div>
      </aside>

      <main className="main-content">
        <header className="header" style={{ marginBottom: 30 }}>
          <div className="header-search">
            <Search size={18} style={{ position: 'absolute', left: 16, top: 16, color: '#A3AED0' }} />
            <input type="text" placeholder="Search accounts, domains or threats..." />
          </div>
          <div className="header-actions">
            <div style={{ background: 'white', padding: '10px 20px', borderRadius: '40px', boxShadow: 'var(--shadow-sm)', display: 'flex', gap: 15, alignItems: 'center' }}>
              <span style={{ fontSize: 11, fontWeight: 700, color: '#A3AED0' }}>THREAT LEVEL</span>
              <span style={{ fontSize: 18, fontWeight: 800, color: threatLevel > 2 ? '#EE5D50' : (threatLevel > 1 ? '#FFB547' : '#01B574') }}>
                {threatLevel === 3 ? 'CRITICAL' : (threatLevel === 2 ? 'ELEVATED' : 'LOW')}
              </span>
            </div>
            <div className="btn-icon" onClick={() => setThreatLevel(t => (t % 3) + 1)}><Bell size={20} color="#707EAE" /></div>
            <div className="profile" style={{ width: 44, height: 44, borderRadius: 12, background: 'linear-gradient(135deg, #0047FF 0%, #0036C2 100%)', display: 'flex', alignItems: 'center', justifyContent: 'center', color: 'white', fontWeight: 800 }}>AD</div>
          </div>
        </header>

        {activeTab === 'Dashboard' && renderDashboard()}
        {activeTab === 'MS Intel' && renderEmailIntel()}
        {activeTab === 'Threat Lab' && renderThreatLab()}
        {activeTab === 'MS Predictions' && renderKaggleDataset()}
        {activeTab === 'Network' && <div className="card">Network View Active...</div>}

        {selectedAnomaly && (
          <div style={{ position: 'fixed', top: 0, left: 0, width: '100%', height: '100%', background: 'rgba(0,0,0,0.6)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1000, backdropFilter: 'blur(4px)' }}>
            <div className="card" style={{ width: 500, padding: 30 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 20 }}>
                <h2>Investigate Behaviour</h2>
                <button onClick={() => setSelectedAnomaly(null)} style={{ border: 'none', background: 'none', cursor: 'pointer', fontSize: 24 }}>×</button>
              </div>
              <div style={{ background: '#F4F7FE', padding: 25, borderRadius: 15 }}>
                <h4 style={{ margin: 0, color: '#EE5D50' }}>{selectedAnomaly.title}</h4>
                <p style={{ fontSize: 14, color: '#707EAE' }}>{selectedAnomaly.subtitle}</p>
                <div style={{ display: 'flex', gap: 10, margin: '15px 0' }}>
                  <div style={{ padding: '5px 15px', borderRadius: '10px', background: 'white', fontWeight: 800, color: getScoreColor(selectedAnomaly.riskScore || 0) }}>
                    SCORE: {selectedAnomaly.riskScore || '--'}
                  </div>
                  <div style={{ padding: '5px 15px', borderRadius: '10px', background: getScoreColor(selectedAnomaly.riskScore || 0), color: 'white', fontWeight: 800 }}>
                    {getScoreLabel(selectedAnomaly.riskScore || 0)}
                  </div>
                </div>
                <div style={{ marginTop: 15, padding: 15, background: 'white', borderRadius: 10, borderLeft: '4px solid #EE5D50' }}>
                  <p style={{ margin: 0, fontSize: 13, lineHeight: 1.6 }}>{selectedAnomaly.details || 'Baseline anomaly detected via automated behavioural scoring engine.'}</p>
                </div>
              </div>
              <div style={{ display: 'flex', gap: 10, marginTop: 30 }}>
                <button className="btn-small" style={{ flex: 1, height: 50, background: '#EE5D50', color: 'white', border: 'none' }}>Isolate Node</button>
                <button className="btn-small" style={{ flex: 1, height: 50, background: 'white', border: '1px solid #0047FF', color: '#0047FF' }}>Manual Review</button>
              </div>
            </div>
          </div>
        )}
      </main>

      <style>{`
        .pulse-green {
          animation: pulse-green 2s infinite;
        }
        @keyframes pulse-green {
          0% { box-shadow: 0 0 0 0 rgba(1, 181, 116, 0.4); }
          70% { box-shadow: 0 0 0 10px rgba(1, 181, 116, 0); }
          100% { box-shadow: 0 0 0 0 rgba(1, 181, 116, 0); }
        }
        .kill-chain-visualizer {
          display: flex;
          justify-content: space-between;
          margin-top: 30px;
          position: relative;
        }
        .kill-chain-step {
          display: flex;
          flex-direction: column;
          align-items: center;
          position: relative;
          z-index: 1;
          flex: 1;
        }
        .step-icon {
          width: 50px;
          height: 50px;
          border-radius: 50%;
          display: flex;
          align-items: center;
          justify-content: center;
          background: #F4F7FE;
          color: #A3AED0;
          margin-bottom: 10px;
          border: 2px solid #F4F7FE;
        }
        .kill-chain-step.completed .step-icon {
          background: #E6F9F1;
          color: #01B574;
          border-color: #01B574;
        }
        .kill-chain-step.active .step-icon {
          background: #FFF5F4;
          color: #EE5D50;
          border-color: #EE5D50;
          box-shadow: 0 0 15px rgba(238, 93, 80, 0.4);
        }
        .step-label {
          font-weight: 700;
          font-size: 14px;
          color: #1B2559;
          margin-bottom: 5px;
        }
        .step-desc {
          font-size: 11px;
          color: #A3AED0;
          text-align: center;
        }
        .step-connector {
          position: absolute;
          top: 25px;
          left: calc(50% + 25px);
          width: calc(100% - 50px);
          height: 2px;
          background: #F4F7FE;
          z-index: -1;
        }
        .kill-chain-step.completed + .kill-chain-step .step-connector {
          background: #01B574;
        }
        .blink-text {
          animation: blink 1.5s infinite;
        }
        @keyframes blink {
          0% { opacity: 1; }
          50% { opacity: 0.5; }
          100% { opacity: 1; }
        }
        .forensic-item {
           display: flex;
           align-items: center;
           gap: 15px;
           padding: 12px;
           background: #F4F7FE;
           border-radius: 12px;
           margin-bottom: 10px;
        }
        .f-icon {
           width: 36px;
           height: 36px;
           background: #1B2559;
           color: white;
           display: flex;
           align-items: center;
           justify-content: center;
           border-radius: 8px;
           font-weight: 800;
           font-size: 12px;
        }
        .f-name {
           font-size: 13px;
           font-weight: 700;
           color: #1B2559;
        }
        .f-meta {
           font-size: 11px;
           color: #A3AED0;
        }
      `}</style>
    </div>
  );
}

export default App;
