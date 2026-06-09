const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const http = require('http');
const { Server } = require('socket.io');
const fs = require('fs');
const csv = require('csv-parser');
require('dotenv').config();

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
    cors: {
        origin: "*",
        methods: ["GET", "POST"]
    }
});

app.use(cors());
app.use(express.json());

// MongoDB connection (optional - app runs without it)
let isMongoConnected = false;
mongoose.connect(process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017/threat-hunting', {
    serverSelectionTimeoutMS: 5000
}).then(() => {
    isMongoConnected = true;
    console.log('✓ MongoDB connected');
})
.catch(err => {
    console.warn('⚠ MongoDB not available - running in demo mode. Error:', err.message);
});

// Defined Schemas
const AnomalySchema = new mongoose.Schema({
    title: String,
    subtitle: String,
    severity: String,
    time: { type: Date, default: Date.now },
    status: { type: String, default: 'active' },
    details: String,
    category: String,
    riskScore: Number
});

const EndpointSchema = new mongoose.Schema({
    name: String,
    ip: String,
    status: String,
    health: Number,
    lastSeen: { type: Date, default: Date.now }
});

const NetworkLogSchema = new mongoose.Schema({
    source: String,
    destination: String,
    protocol: String,
    size: String,
    riskScore: Number,
    timestamp: { type: Date, default: Date.now }
});

const EmailLogSchema = new mongoose.Schema({
    user: String,
    action: String,
    location: String,
    riskScore: Number,
    details: String,
    timestamp: { type: Date, default: Date.now }
});

const Anomaly = mongoose.model('Anomaly', AnomalySchema);
const Endpoint = mongoose.model('Endpoint', EndpointSchema);
const NetworkLog = mongoose.model('NetworkLog', NetworkLogSchema);
const EmailLog = mongoose.model('EmailLog', EmailLogSchema);

// Microsoft Security Incident Prediction Dataset Schema
const KaggleIncidentSchema = new mongoose.Schema({}, { strict: false }); // Allow dynamic schema due to 80+ columns
const KaggleIncident = mongoose.model('KaggleIncident', KaggleIncidentSchema);

// API Routes
app.get('/api/anomalies', async (req, res) => {
    try {
        const anomalies = await Anomaly.find().sort({ time: -1 }).limit(50);
        res.json(anomalies);
    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});

app.get('/api/endpoints', async (req, res) => {
    try {
        const endpoints = await Endpoint.find();
        res.json(endpoints);
    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});

app.get('/api/network-logs', async (req, res) => {
    try {
        const logs = await NetworkLog.find().sort({ timestamp: -1 }).limit(50);
        res.json(logs);
    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});

app.get('/api/email-logs', async (req, res) => {
    try {
        const logs = await EmailLog.find().sort({ timestamp: -1 }).limit(50);
        res.json(logs);
    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});

// Import Microsoft Security Incident Dataset route
app.post('/api/kaggle/seed', async (req, res) => {
    // Look for the Kaggle Microsoft Security Incident Prediction CSV
    const filePath = './server/data/GUIDE_Train.csv';

    if (!fs.existsSync(filePath)) {
        return res.status(404).json({ success: false, message: 'Dataset not found! Please ensure it is placed at "server/data/GUIDE_Train.csv"' });
    }

    try {
        await KaggleIncident.deleteMany({});

        let results = [];
        let count = 0;

        fs.createReadStream(filePath)
            .pipe(csv())
            .on('data', (data) => {
                // Read a sample of 1,000 records to prevent out-of-memory errors on massive 16GB dataset
                if (count < 1000) {
                    results.push(data);
                    count++;
                }
            })
            .on('end', async () => {
                await KaggleIncident.insertMany(results);
                res.json({ success: true, message: `Successfully seeded ${count} sample records from the Kaggle Dataset into the database.` });
            });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

app.get('/api/kaggle/data', async (req, res) => {
    try {
        const incidents = await KaggleIncident.find().limit(50);
        res.json(incidents);
    } catch (err) {
        res.status(500).json({ message: err.message });
    }
});

// New endpoint for Threat Lab Simulation
app.get('/api/threat-lab/scenario', (req, res) => {
    res.json({
        id: "APT-28-SIM",
        name: "Fancy Bear Emulation",
        objective: "Exfiltrate database credentials via DLL side-loading",
        currentStage: 3,
        stages: [
            { id: 1, name: "Reconnaissance", status: "completed" },
            { id: 2, name: "Weaponization", status: "completed" },
            { id: 3, name: "Delivery", status: "active" },
            { id: 4, name: "Exploitation", status: "pending" },
            { id: 5, name: "Command & Control", status: "pending" }
        ]
    });
});

// Socket.io Real-time Simulation
io.on('connection', (socket) => {
    console.log('Client connected for real-time hunting');

    const getRiskScore = (type) => {
        if (type === 'auth') return Math.floor(Math.random() * 21); // 0-20
        if (type === 'email') return Math.floor(Math.random() * 30) + 21; // 21-50
        if (type === 'malware') return Math.floor(Math.random() * 40) + 51; // 51-90
        if (type === 'exfil') return Math.floor(Math.random() * 10) + 91; // 91-100
        return Math.floor(Math.random() * 100);
    };

    const interval = setInterval(async () => {
        const protocols = ["HTTPS", "SSH", "FTP", "DNS", "SMB", "RDP", "SMTP"];

        // --- Network / File Exchange Logic ---
        const isFileExchange = Math.random() > 0.6;
        const newLog = {
            source: `192.168.1.${Math.floor(Math.random() * 254)}`,
            destination: isFileExchange ? `${Math.floor(Math.random() * 254)}.x.x.x` : `10.0.0.${Math.floor(Math.random() * 254)}`,
            protocol: isFileExchange ? "FTP" : protocols[Math.floor(Math.random() * protocols.length)],
            size: isFileExchange ? `${(Math.random() * 5).toFixed(2)}GB` : `${Math.floor(Math.random() * 1000)}KB`,
            riskScore: isFileExchange ? getRiskScore('exfil') : getRiskScore('malware'),
            timestamp: new Date()
        };
        socket.emit('new_network_log', newLog);

        if (isFileExchange && newLog.riskScore > 90) {
            socket.emit('new_anomaly', {
                title: "Massive File Exchange Detected",
                subtitle: `External transfer from ${newLog.source}`,
                severity: "critical",
                riskScore: newLog.riskScore,
                time: new Date(),
                details: `Unexpected outbound transfer of ${newLog.size} to external IP. Behavioural baseline exceeded by 400%.`,
                category: "Exfiltration"
            });
        }

        // --- Email / Auth / Behavioural Logic ---
        if (Math.random() > 0.5) {
            const scenarios = [
                { action: "Late Entry Auth", type: 'auth', details: "User logged in at 03:15 AM (Outside typical 08:00-18:00 window)." },
                { action: "Suspicious Email ID", type: 'email', details: "Email received from 'invoice-update@unverified-domain.com'." },
                { action: "Password Reset Attempt", type: 'auth', details: "Multiple failed password reset requests detected." },
                { action: "Internal Forwarding", type: 'email', details: "Auto-forwarding rule created to external personal Gmail account." }
            ];
            const event = scenarios[Math.floor(Math.random() * scenarios.length)];
            const score = getRiskScore(event.type);

            const emailLog = {
                user: `employee_${Math.floor(Math.random() * 50)}@company.com`,
                action: event.action,
                location: ["Kiev, UA", "San Jose, US", "Mumbai, IN", "Sydney, AU"][Math.floor(Math.random() * 4)],
                riskScore: score,
                details: event.details,
                timestamp: new Date()
            };
            socket.emit('new_email_log', emailLog);

            if (score > 30) {
                socket.emit('new_anomaly', {
                    title: event.action,
                    subtitle: `User Behaviour Deviation: ${score}/100`,
                    severity: score > 50 ? 'high' : 'medium',
                    riskScore: score,
                    time: new Date(),
                    details: event.details,
                    category: event.type === 'auth' ? "Identity" : "Email"
                });
            }
        }

        // --- Malware Detection Logic ---
        if (Math.random() > 0.95) { // Down from 0.8
            const malwareScore = getRiskScore('malware');
            const malwareScenarios = [
                { title: "Fireless Malware Injection", det: "Code injection into memory resident process (lsass.exe)." },
                { title: "Trojan Pattern Detected", det: "Signature match for 'Emotet' variant during runtime scan." },
                { title: "Ransomware Canary Alert", det: "Unauthorized encryption attempt in /Documents/ folder." }
            ];
            const event = malwareScenarios[Math.floor(Math.random() * malwareScenarios.length)];
            socket.emit('new_anomaly', {
                title: event.title,
                subtitle: `Endpoint threat score: ${malwareScore}`,
                severity: "high",
                riskScore: malwareScore,
                time: new Date(),
                details: event.det,
                category: "Malware"
            });
        }

        // --- Kaggle Dataset Microsoft Telemetry Live Stream ---
        // Pumping data almost constantly now to completely drive the UI
        if (Math.random() > 0.1) {
            try {
                const count = await KaggleIncident.countDocuments();
                if (count > 0) {
                    const random = Math.floor(Math.random() * count);
                    const incident = await KaggleIncident.findOne().skip(random);
                    if (incident && incident.IncidentId) {
                        let severityCode = "medium";
                        let riskScore = 50;
                        if (incident.Severity === 'Low') { riskScore = 15; severityCode = "low"; }
                        else if (incident.Severity === 'Medium') { riskScore = 45; severityCode = "medium"; }
                        else if (incident.Severity === 'High') { riskScore = 75; severityCode = "high"; }
                        else if (incident.Severity === 'Critical') { riskScore = 95; severityCode = "critical"; }
                        else if (incident.Resolution === 'True Positive') { riskScore = 88; severityCode = "high"; }

                        socket.emit('new_anomaly', {
                            title: `[MS] ${incident.Category || 'Malware Telemetry'}`,
                            subtitle: `Resolution: ${incident.Resolution || 'Pending'}`,
                            severity: severityCode,
                            riskScore: riskScore,
                            time: new Date(),
                            details: `Kaggle Microsoft GUIDE Incident (ID: ${incident.IncidentId.substring(0, 8)}...). Suspicion Level: ${incident.SuspicionLevel}.`,
                            category: "Telemetry"
                        });
                    }
                }
            } catch (err) {
                console.error("Kaggle flow error", err);
            }
        }

    }, 4000);

    socket.on('disconnect', () => clearInterval(interval));
});

// Seed mock data
async function seedData() {
    await Anomaly.deleteMany({});
    await Endpoint.deleteMany({});
    await NetworkLog.deleteMany({});
    await EmailLog.deleteMany({});

    console.log('Cleared old data for fresh seed...');

    const initialAnomalies = [
        { title: "Late Entry Authenticated", subtitle: "User 'admin-corp' login at 02:45 AM", severity: "medium", details: "Successful login from typical office workstation but at highly unusual hour.", category: "Identity", riskScore: 18 },
        { title: "Suspicious Email Attachment", subtitle: "Malicious macro in 'PO_9921.docm'", severity: "high", details: "Emotet dropper detected in sandboxed execution.", category: "Email", riskScore: 72 },
        { title: "Large File Exchange", subtitle: "12.4 GB zipped archive sent to Mega.nz", severity: "critical", details: "Data exfiltration attempt by disgruntled employee account.", category: "Exfiltration", riskScore: 98 },
        { title: "Malware Detection: Cobalt Strike", subtitle: "Beacon detected on HR-WKS-02", severity: "critical", details: "C2 communication established to known malicious domain.", category: "Malware", riskScore: 91 },
        { title: "Fireless Malware Activity", subtitle: "PowerShell encoding bypass", severity: "high", details: "Execution of base64 encoded strings in hidden window.", category: "Malware", riskScore: 65 }
    ];

    await Anomaly.create(initialAnomalies);

    const initialEndpoints = [
        { name: "WIN-SRV-01", ip: "10.0.0.4", status: "Healthy", health: 98 },
        { name: "SEC-WKS-04", ip: "10.0.0.82", status: "High Risk", health: 22 },
        { name: "CEO-LAPTOP", ip: "10.0.0.15", status: "Healthy", health: 95 },
        { name: "DNS-PRIM-01", ip: "10.0.0.1", status: "Healthy", health: 100 },
        { name: "DB-PROD-SQL", ip: "10.0.0.22", status: "Warning", health: 78 }
    ];

    await Endpoint.create(initialEndpoints);

    // Create 30 fake network logs
    const netLogs = Array.from({ length: 30 }).map((_, i) => ({
        source: `192.168.1.${10 + i}`,
        destination: `10.0.0.${50 + i}`,
        protocol: i % 3 === 0 ? "FTP" : "HTTPS",
        size: i % 5 === 0 ? `${(Math.random() * 2).toFixed(1)}GB` : `${Math.floor(Math.random() * 500)}KB`,
        riskScore: i % 5 === 0 ? 92 : 12,
        timestamp: new Date(Date.now() - i * 3600000)
    }));
    await NetworkLog.create(netLogs);

    // Create 30 fake email logs
    const emailLogs = Array.from({ length: 30 }).map((_, i) => ({
        user: `user_${i}@company.com`,
        action: i % 4 === 0 ? "Suspicious Email" : (i % 7 === 0 ? "Late Entry Auth" : "Login"),
        location: ["London", "Paris", "New York", "Remote"][i % 4],
        riskScore: i % 4 === 0 ? 45 : 5,
        details: "Behavioural profiling active.",
        timestamp: new Date(Date.now() - i * 1800000)
    }));
    await EmailLog.create(emailLogs);

    console.log('Successfully seeded broad dataset for Behavioural Analysis');
}

seedData();

const PORT = process.env.PORT || 5000;
server.listen(PORT, '0.0.0.0', () => console.log(`Server running on port ${PORT}`));
