# AI-Powered Threat Detection & Response System

# Top Project for SOC Analysts, Security Engineers, Threat Analysts

## Project Overview

This is an enterprise-grade AI-powered security operations center (SOC) system that provides:

- Real-time log monitoring (Linux/Windows)
- ML-based anomaly detection
- Multi-channel alerting (Email, Telegram, Discord)
- Web dashboard for security monitoring
- Automated response capabilities

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    Threat Detection System                      │
├─────────────────────────────────────────────────────────────────┤
│  Log Sources          │  ML Engine        │  Alert System       │
│  ─────────────        │  ─────────        │  ───────────        │
│  • Linux auth.log     │  • Isolation Forest│  • Email           │
│  • Windows Event Logs │  • One-Class SVM   │  • Telegram        │
│  • Network Traffic    │  • LSTM Autoencoder│  • Discord          │
│  • Custom Logs        │  • Random Forest   │  • Webhook          │
├─────────────────────────────────────────────────────────────────┤
│  Dashboard            │  Auto-Response     │  Storage            │
│  ─────────            │  ───────────       │  ──────             │
│  • Flask/FastAPI      │  • IP Blocking     │  • Elasticsearch   │
│  • Real-time Charts   │  • Process Kill    │  • SQLite          │
│  • Alert History      │  • Quarantine      │  • Redis Cache      │
└─────────────────────────────────────────────────────────────────┘
```

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Run the system
python src/main.py --dashboard

# Access dashboard
# Open http://localhost:5000 in your browser
```

## Dashboard

The web-based dashboard provides real-time monitoring of threats, alerts, and system metrics:

![AI Threat Detection Dashboard](docs/images/dashboard_screenshot.png)

**Dashboard Features:**

- Real-time threat visualization
- Alert timeline and severity distribution
- Event monitoring and analysis
- System status and metrics
- Multi-panel analytics view

## Configuration

Edit `config/settings.yaml` to customize:

- Log sources and paths
- ML model parameters
- Alert thresholds
- Auto-response rules

## Modules

- `src/core/` - Log collection and parsing
- `src/ml/` - Machine learning anomaly detection
- `src/alerts/` - Notification system
- `src/dashboard/` - Web UI
- `src/auto_response/` - Automated threat response
- `src/integrations/` - ELK Stack and external integrations

## License

MIT License
