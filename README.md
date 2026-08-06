# Design and Implementation of a Hybrid Honeypot System for Network Attack Detection and Analysis with Real-Time Visualization and Alerting

A comprehensive hybrid cyber honeypot system designed to secure networks, integrating a high-interaction Cowrie honeypot and a low-interaction OpenCanary honeypot, featuring a fully automated detection, analysis, and alerting architecture.

## Overview

- **Brute Force Detection:** Monitors and logs SSH brute-force attacks using Cowrie.
- **Service Simulation:** Simulates critical services (HTTP, FTP, MySQL) to detect reconnaissance activities using OpenCanary.
- **Session Logging:** Captures successful SSH sessions and logs executed commands in detail.
- **Real-Time Alerts:** Provides instant notifications for malicious activities via the Telegram Bot API.
- **Web Dashboard:** Features role-based access control (Security Analyst / Security Admin) for monitoring and management.
- **Forensic Reporting:** Exports detailed forensic PDF reports with security recommendations.

## Technical Stack

- **Backend:** Python 3, Flask
- **Database:** SQLite
- **Containerization:** Docker & Docker Compose
- **Honeypots:** Cowrie, OpenCanary
- **Reporting:** ReportLab

## Project Structure
├── cowrie/                  # Cowrie honeypot configurations
├── opencanary-config/       # OpenCanary honeypot configurations
├── python-services/         # log_collector.py + alert_service.py
├── flask-dashboard/         # Web dashboard (app.py + templates)
├── docker-compose.yml       # Docker containers orchestration
└── docs/                    # UML diagrams and documentation


## Getting Started

1. Clone the repository:
git clone https://github.com/abobakrali0199-star/hybrid-honeypot-system.git


2. Create a `.env` file based on `.env.example` and add your Telegram API credentials.

3. Start the system:
docker compose up -d


4. Access the dashboard at: `http://localhost:5000`

## Academic Project

This system was developed as a graduation thesis project, 2026.

## License

This project is strictly for academic and educational purposes.
