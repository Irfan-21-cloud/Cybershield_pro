# CyberShield Pro — Cyber Threat Monitoring & Mini SOC

Defensive educational Mini-SOC built with Python, Flask, SQLite, Bootstrap, JavaScript, Chart.js and optional Nmap.

## Features
- Secure login and admin/analyst roles
- SOC dashboard and charts
- Security events and rule-based threat detection
- Risk scoring and suspicious IP tracking
- Log paste + .log/.txt upload
- Authorized Nmap scanner + history
- Alert resolution
- PDF security reports
- Demo dataset

## Demo login
Username: `admin`
Password: `admin123`

Change the password and SECRET_KEY before real deployment.

## Run
```powershell
python -m venv venv
venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
python app.py
```
Open http://127.0.0.1:5000

If PowerShell blocks activation:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
venv\\Scripts\\Activate.ps1
```

Only scan localhost or systems you own/have explicit authorization to assess.
