# Behaviour-Centric Threat Hunting System (MERN Stack)

A proactive cybersecurity monitoring platform focusing on User and Entity Behaviour Analytics (UEBA).

## 🚀 Architecture
- **Frontend**: React + TypeScript + Chart.js + Lucide-React
- **Backend**: Node.js + Express
- **Database**: MongoDB (Mongoose)

## ✨ Features
- **Behavioural Baselines**: Real-time comparison against historical patterns.
- **Anomaly Detection**: API-driven alert system.
- **Risk Scoring**: Visual risk distribution analytics.
- **MERN Stack**: Scalable and modern architecture.

## 🩸 Advanced Threat Lab
The **Advanced Threat Lab** is an interactive, live sandbox environment designed to emulate high-severity cybersecurity incidents using real-world Microsoft teleportation data.
- **Interactive Sandbox Simulation**: Users can trigger an "Active Attack" to simulate an ongoing breach. 
- **Real-Time Attack Metrics**: Watch the attack escalate dynamically with live counters tracking **Infected Nodes**, **Data Exfiltrated (MB)**, **Time Elapsed**, and dropping **AI Confidence Scores**.
- **Data-Driven Context**: The lab dynamically attaches itself to real-world incidents pulled directly from the ingested Microsoft Kaggle dataset (e.g. `Incident ID`, `Resolution`, `Severity`).
- **AI Containment Playbooks**: Users can execute emergency SOC playbooks (e.g., *Isolate Endpoint Node*, *Terminate Process Tree*). Activating an AI Containment policy executes a simulated defense function that, upon completion, automatically halts the active attack simulation and locks down the environment.

## 📊 Microsoft Kaggle GUIDE Dataset Integration
This platform is directly integrated against a huge fraction of the renowned Microsoft Security Incident Prediction (GUIDE) Dataset. 
1. **Streaming Ingestion**: The Node backend utilizes robust `csv-parser` memory streaming to ingest thousands of real-world Microsoft telemetry records instantly without crashing the local machine.
2. **"MS Intel" Dynamic Live Feed**: Replaces fake mock generators. The Socket.io backend actively queries the Mongo Database for true Microsoft Kaggle Incident logs (including Suspicion Levels and False/True Positive resolutions) and streams them dynamically into the MERN interface via WebSockets.

## 🛠️ Setup & Installation

### 1. Backend Setup
```bash
cd server
npm install
node index.js
```

### 2. Frontend Setup
```bash
cd client
npm install
npm run dev
```

### 3. Root Level (Run Both)
```bash
npm install
npm run dev
```

## 📂 Project Structure
- `client/`: React frontend source code.
- `server/`: Express backend and MongoDB models.
- `package.json`: Project orchestration.
