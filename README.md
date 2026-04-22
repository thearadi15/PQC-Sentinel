# 🛡️ PQC-Sentinel

**PQC-Sentinel** is a powerful cybersecurity auditing tool designed to identify quantum-vulnerable infrastructure. It discovery assets, inspects TLS configurations, and identifies Post-Quantum Cryptography (PQC) readiness.

![PQC Scanner Dashboard](https://raw.githubusercontent.com/thearadi15/PQC-Sentinel/main/screenshot.png) *(Note: Link will work after upload)*

## 🚀 Key Features
- **Asset Discovery**: Automated port scanning and service identification.
- **TLS Auditing**: Deep inspection of certificates and handshake protocols.
- **PQC Analysis**: Detection of NIST-standardized Post-Quantum algorithms (ML-KEM, ML-DSA, etc.).
- **QVS Scoring**: A proprietary **Quantum Vulnerability Score** (0-100) to prioritize remediation.
- **CBOM Generation**: Automated Cryptographic Bill of Materials (CBOM) for compliance and governance.

## 🛠️ Architecture
- **Backend**: Python FastAPI core (running in WSL/Linux for robust Nmap integration).
- **Frontend**: React + Vite with a high-density, dark-themed HUD aesthetic.
- **Engine**: Custom Python engine leveraging `python-nmap` and `cryptography`.

## 🚦 Getting Started

### Prerequisites
- **WSL (Ubuntu)**: Required for the backend engine.
- **Nmap**: Must be installed in the WSL environment.
- **Node.js & Python 3.12+**.

### Installation
1. **Clone the Repo**:
   ```bash
   git clone https://github.com/thearadi15/PQC-Sentinel.git
   cd PQC-Sentinel
   ```

2. **Backend Setup (WSL)**:
   ```bash
   cd backend
   python -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```

3. **Frontend Setup**:
   ```bash
   cd frontend
   npm install
   ```

### Execution
- Run the backend: `python backend/main.py`
- Run the frontend: `npm run dev` (Frontend)

## 📜 License
This project is licensed under the MIT License.
