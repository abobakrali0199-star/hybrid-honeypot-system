"""
Hybrid Honeypot System - Security Dashboard
Threat Detection & Analysis Platform
"""

from flask import Flask, render_template, request, redirect, url_for, session, jsonify
from werkzeug.security import check_password_hash, generate_password_hash
from functools import wraps
import sqlite3
import secrets
from datetime import datetime, timedelta
import traceback

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
app.config['SESSION_COOKIE_SECURE'] = False
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

DB_PATH = "/app/db/attacks.db"

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

# ═══════════════════════════════════════════════════════════════
# AUTH HELPERS
# ═══════════════════════════════════════════════════════════════

def verify_user(username, password):
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = cur.fetchone()
        conn.close()
        if user and check_password_hash(user['password_hash'], password):
            return dict(user)
        return None
    except Exception as e:
        print(f"ERROR verify_user: {e}")
        return None

def create_session(user_id, user_role):
    try:
        conn = get_db()
        cur = conn.cursor()
        token = secrets.token_urlsafe(32)
        expires = datetime.utcnow() + timedelta(hours=8)
        cur.execute("""
            INSERT INTO sessions (user_id, session_token, created_at, expires_at, is_active)
            VALUES (?, ?, ?, ?, 1)
        """, (user_id, token, datetime.utcnow(), expires))
        conn.commit()
        conn.close()
        return token
    except Exception as e:
        print(f"ERROR create_session: {e}")
        return None

def validate_session(token):
    if not token:
        return None
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("""
            SELECT s.*, u.username, u.user_role 
            FROM sessions s 
            JOIN users u ON s.user_id = u.user_id 
            WHERE s.session_token = ? AND s.is_active = 1 AND s.expires_at > ?
        """, (token, datetime.utcnow()))
        session_data = cur.fetchone()
        conn.close()
        return dict(session_data) if session_data else None
    except Exception as e:
        print(f"ERROR validate_session: {e}")
        return None

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        token = session.get('session_token')
        session_data = validate_session(token)
        if not session_data:
            return redirect(url_for('login'))
        request.user = session_data
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        token = session.get('session_token')
        session_data = validate_session(token)
        if not session_data or session_data['user_role'] != 'security_admin':
            return redirect(url_for('login'))
        request.user = session_data
        return f(*args, **kwargs)
    return decorated_function

def analyst_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        token = session.get('session_token')
        session_data = validate_session(token)
        if not session_data or session_data['user_role'] not in ['soc_analyst', 'security_admin']:
            return redirect(url_for('login'))
        request.user = session_data
        return f(*args, **kwargs)
    return decorated_function

# ═══════════════════════════════════════════════════════════════
# DATA HELPERS (NEW)
# ═══════════════════════════════════════════════════════════════

def get_shell_sessions_with_commands(limit=15):
    """يرجع قائمة بآخر shell sessions، كل واحدة مع الأوامر اللي اتنفذت فيها"""
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("""
            SELECT ss.session_id, ss.attacker_ip, ss.username_used, ss.shell_type,
                   ss.start_time, ss.end_time, hl.source_honeypot
            FROM shell_sessions ss
            LEFT JOIN honeypot_logs hl ON ss.log_id = hl.log_id
            ORDER BY ss.session_id DESC
            LIMIT ?
        """, (limit,))
        sessions = [dict(row) for row in cur.fetchall()]

        for s in sessions:
            cur.execute("""
                SELECT command_text, timestamp FROM commands_log
                WHERE shell_session_id = ?
                ORDER BY command_id ASC
            """, (s['session_id'],))
            s['commands'] = [dict(row) for row in cur.fetchall()]

        conn.close()
        return sessions
    except Exception as e:
        print(f"ERROR get_shell_sessions_with_commands: {e}")
        return []

def get_honeypot_breakdown():
    """يرجع عدد الهجمات لكل نوع honeypot (cowrie / opencanary)"""
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("""
            SELECT source_honeypot, COUNT(*) as cnt
            FROM honeypot_logs
            GROUP BY source_honeypot
        """)
        result = {row['source_honeypot']: row['cnt'] for row in cur.fetchall()}
        conn.close()
        return result
    except Exception as e:
        print(f"ERROR get_honeypot_breakdown: {e}")
        return {}

def get_security_recommendations(attack_types_present):
    """يرجع توصيات أمنية بناءً على أنواع الهجمات الموجودة في البيانات"""
    recommendations = {
        'brute_force': {
            'title': 'Brute Force (SSH) Attacks',
            'items': [
                'Disable password-based SSH authentication; enforce key-based authentication only.',
                'Disable direct root login over SSH (set PermitRootLogin no).',
                'Deploy fail2ban or an equivalent tool to auto-block IPs after repeated failed logins.',
                'Change the default SSH port (22) to reduce automated scanning hits.',
                'Enforce a strong password policy and enable multi-factor authentication (MFA) for remote access.',
                'Restrict SSH access to known/trusted IP ranges via firewall rules or a VPN/bastion host.'
            ]
        },
        'shell_command': {
            'title': 'Post-Compromise Shell Command Execution',
            'items': [
                'Apply the principle of least privilege; never run exposed services as root.',
                'Deploy host-based intrusion detection (HIDS) or EDR to monitor command execution in real time.',
                'Enable command auditing (e.g., auditd) with centralized, tamper-resistant logging.',
                'Segment the network to limit lateral movement if a host is compromised.',
                'Apply security patches and updates regularly to close known vulnerabilities.',
                'Restrict or monitor outbound internet access from servers to prevent payload downloads (e.g., wget/curl to malicious hosts).'
            ]
        },
        'recon': {
            'title': 'Port Scanning / Reconnaissance',
            'items': [
                'Deploy a default-deny firewall; expose only the ports strictly required for operation.',
                'Use an Intrusion Detection/Prevention System (IDS/IPS) to detect and block scanning behavior.',
                'Implement network segmentation and a DMZ for any publicly facing services.',
                'Apply rate-limiting / connection throttling on exposed services.',
                'Run regular internal vulnerability scans to identify and close unnecessary open ports.',
                'Consider port-knocking or VPN-gated access for sensitive internal services.'
            ]
        }
    }
    return [recommendations[t] for t in ['brute_force', 'shell_command', 'recon'] if t in attack_types_present and t in recommendations]

# ═══════════════════════════════════════════════════════════════
# MAIN ROUTES
# ═══════════════════════════════════════════════════════════════

@app.route('/', methods=['GET'])
def index():
    token = session.get('session_token')
    session_data = validate_session(token)
    if session_data:
        if session_data['user_role'] == 'security_admin':
            return redirect(url_for('admin_dashboard'))
        else:
            return redirect(url_for('analyst_dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        if not username or not password:
            error = 'Username and password are required'
        else:
            user = verify_user(username, password)
            if user:
                token = create_session(user['user_id'], user['user_role'])
                if token:
                    session['session_token'] = token
                    if user['user_role'] == 'security_admin':
                        return redirect(url_for('admin_dashboard'))
                    else:
                        return redirect(url_for('analyst_dashboard'))
                else:
                    error = 'Failed to create session. Try again.'
            else:
                error = 'Invalid username or password'
    return render_template('login.html', error=error)

@app.route('/admin', methods=['GET'])
@admin_required
def admin_dashboard():
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) as count FROM honeypot_logs")
        total_logs = cur.fetchone()['count']
        cur.execute("SELECT COUNT(DISTINCT attacker_ip) as count FROM honeypot_logs")
        unique_attackers = cur.fetchone()['count']
        cur.execute("SELECT COUNT(*) as count FROM users")
        total_users = cur.fetchone()['count']
        cur.execute("""
            SELECT log_id, source_honeypot, attack_type, attacker_ip, target_port,
                   service_name, timestamp, success
            FROM honeypot_logs ORDER BY timestamp DESC LIMIT 15
        """)
        recent_attacks = [dict(row) for row in cur.fetchall()]
        conn.close()

        honeypot_breakdown = get_honeypot_breakdown()
        shell_sessions = get_shell_sessions_with_commands(limit=10)

        return render_template('admin_dashboard.html',
                                user=request.user,
                                total_logs=total_logs,
                                unique_attackers=unique_attackers,
                                total_users=total_users,
                                recent_attacks=recent_attacks,
                                honeypot_breakdown=honeypot_breakdown,
                                shell_sessions=shell_sessions)
    except Exception as e:
        print(f"ERROR admin_dashboard: {e}")
        traceback.print_exc()
        return f"<h1>Error loading dashboard</h1><pre>{str(e)}</pre>", 500

@app.route('/analyst', methods=['GET'])
@analyst_required
def analyst_dashboard():
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) as count FROM honeypot_logs")
        total_logs = cur.fetchone()['count']
        cur.execute("SELECT COUNT(DISTINCT attack_type) as count FROM honeypot_logs")
        attack_types = cur.fetchone()['count']
        cur.execute("""
            SELECT log_id, source_honeypot, attack_type, attacker_ip, target_port,
                   service_name, timestamp, success
            FROM honeypot_logs ORDER BY timestamp DESC LIMIT 15
        """)
        recent_attacks = [dict(row) for row in cur.fetchall()]
        conn.close()

        honeypot_breakdown = get_honeypot_breakdown()
        shell_sessions = get_shell_sessions_with_commands(limit=10)

        return render_template('analyst_dashboard.html',
                                user=request.user,
                                total_logs=total_logs,
                                attack_types=attack_types,
                                recent_attacks=recent_attacks,
                                honeypot_breakdown=honeypot_breakdown,
                                shell_sessions=shell_sessions)
    except Exception as e:
        print(f"ERROR analyst_dashboard: {e}")
        traceback.print_exc()
        return f"<h1>Error loading dashboard</h1><pre>{str(e)}</pre>", 500

@app.route('/logout', methods=['GET'])
def logout():
    token = session.get('session_token')
    if token:
        try:
            conn = get_db()
            cur = conn.cursor()
            cur.execute("UPDATE sessions SET is_active = 0 WHERE session_token = ?", (token,))
            conn.commit()
            conn.close()
        except:
            pass
    session.clear()
    return redirect(url_for('login'))

# ═══════════════════════════════════════════════════════════════
# USER MANAGEMENT (Admin Only)
# ═══════════════════════════════════════════════════════════════

@app.route('/admin/users', methods=['GET'])
@admin_required
def manage_users():
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT user_id, username, user_role, created_at FROM users ORDER BY created_at DESC")
        users = [dict(row) for row in cur.fetchall()]
        conn.close()
        return render_template('user_management.html', user=request.user, users=users)
    except Exception as e:
        print(f"ERROR manage_users: {e}")
        return f"Error: {e}", 500

@app.route('/api/users/create', methods=['POST'])
@admin_required
def api_create_user():
    try:
        data = request.get_json()
        username = data.get('username', '').strip()
        password = data.get('password', '')

        if not username or not password or len(password) < 8:
            return jsonify({'error': 'Invalid username or weak password (min 8 chars)'}), 400

        password_hash = generate_password_hash(password)

        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute("""
                INSERT INTO users (username, password_hash, user_role, created_at)
                VALUES (?, ?, 'soc_analyst', ?)
            """, (username, password_hash, datetime.utcnow()))
            conn.commit()
            user_id = cur.lastrowid
            conn.close()
            return jsonify({'success': True, 'user_id': user_id, 'message': f'User {username} created successfully'}), 201
        except Exception as e:
            conn.close()
            if 'UNIQUE constraint failed' in str(e):
                return jsonify({'error': 'Username already exists'}), 400
            raise
    except Exception as e:
        print(f"ERROR api_create_user: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/users/delete/<int:user_id>', methods=['DELETE'])
@admin_required
def api_delete_user(user_id):
    try:
        if user_id == request.user['user_id']:
            return jsonify({'error': 'Cannot delete your own account'}), 400

        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT user_role FROM users WHERE user_id = ?", (user_id,))
        target_user = cur.fetchone()

        if not target_user:
            conn.close()
            return jsonify({'error': 'User not found'}), 404

        if target_user['user_role'] == 'security_admin':
            conn.close()
            return jsonify({'error': 'Cannot delete admin accounts'}), 400

        cur.execute("DELETE FROM users WHERE user_id = ?", (user_id,))
        conn.commit()
        conn.close()
        return jsonify({'success': True, 'message': 'User deleted successfully'}), 200
    except Exception as e:
        print(f"ERROR api_delete_user: {e}")
        return jsonify({'error': str(e)}), 500

# ═══════════════════════════════════════════════════════════════
# FORENSIC REPORT EXPORT (Analyst + Admin) — ENHANCED
# ═══════════════════════════════════════════════════════════════

@app.route('/api/report/forensic', methods=['POST'])
@analyst_required
def generate_forensic_report():
    """Generate PDF forensic report with honeypot source, shell sessions, and security recommendations"""
    try:
        from io import BytesIO
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import inch
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        from reportlab.lib import colors

        attacker_ip = request.json.get('attacker_ip', '').strip()
        start_date = request.json.get('start_date', '').strip()
        end_date = request.json.get('end_date', '').strip()

        conn = get_db()
        cur = conn.cursor()

        query = "SELECT * FROM honeypot_logs WHERE 1=1"
        params = []
        if attacker_ip:
            query += " AND attacker_ip = ?"
            params.append(attacker_ip)
        if start_date:
            query += " AND timestamp >= ?"
            params.append(start_date)
        if end_date:
            query += " AND timestamp <= ?"
            params.append(end_date)
        query += " ORDER BY timestamp DESC"

        cur.execute(query, params)
        logs = [dict(row) for row in cur.fetchall()]

        # Shell sessions + commands relevant to this filtered IP (or all if no filter)
        session_query = """
            SELECT ss.session_id, ss.attacker_ip, ss.username_used, ss.shell_type,
                   ss.start_time, ss.end_time
            FROM shell_sessions ss WHERE 1=1
        """
        session_params = []
        if attacker_ip:
            session_query += " AND ss.attacker_ip = ?"
            session_params.append(attacker_ip)
        session_query += " ORDER BY ss.session_id DESC"
        cur.execute(session_query, session_params)
        shell_sessions = [dict(row) for row in cur.fetchall()]

        for s in shell_sessions:
            cur.execute("""
                SELECT command_text, timestamp FROM commands_log
                WHERE shell_session_id = ? ORDER BY command_id ASC
            """, (s['session_id'],))
            s['commands'] = [dict(row) for row in cur.fetchall()]

        conn.close()

        attack_types_present = set(log['attack_type'] for log in logs)
        recommendations = get_security_recommendations(attack_types_present)

        # ── Build PDF ──
        pdf_buffer = BytesIO()
        doc = SimpleDocTemplate(pdf_buffer, pagesize=letter, rightMargin=0.75*inch,
                                 leftMargin=0.75*inch, topMargin=1*inch, bottomMargin=0.75*inch)
        elements = []
        styles = getSampleStyleSheet()

        title_style = ParagraphStyle('CustomTitle', parent=styles['Heading1'], fontSize=22,
                                      textColor=colors.HexColor('#0d7e83'), spaceAfter=12,
                                      alignment=1, fontName='Helvetica-Bold')
        heading_style = ParagraphStyle('CustomHeading', parent=styles['Heading2'], fontSize=13,
                                        textColor=colors.HexColor('#054e54'), spaceAfter=10,
                                        spaceBefore=14, fontName='Helvetica-Bold')
        normal_style = styles['Normal']

        elements.append(Paragraph("HONEYPOT SYSTEM - FORENSIC ATTACK REPORT", title_style))
        elements.append(Spacer(1, 0.2*inch))

        report_timestamp = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')
        metadata_text = f"""
        <b>Report Generated:</b> {report_timestamp}<br/>
        <b>Generated By:</b> {request.user['username']}<br/>
        <b>User Role:</b> {request.user['user_role'].replace('_', ' ').title()}<br/>
        <b>Total Records Found:</b> {len(logs)}<br/>
        """
        if attacker_ip:
            metadata_text += f"<b>Filtered by Attacker IP:</b> {attacker_ip}<br/>"
        if start_date or end_date:
            metadata_text += f"<b>Date Range:</b> {start_date or 'Start'} to {end_date or 'End'}<br/>"
        elements.append(Paragraph(metadata_text, normal_style))
        elements.append(Spacer(1, 0.2*inch))

        # ── Summary ──
        elements.append(Paragraph("SUMMARY STATISTICS", heading_style))
        unique_ips = len(set(log['attacker_ip'] for log in logs)) if logs else 0
        cowrie_count = sum(1 for l in logs if l['source_honeypot'] == 'cowrie')
        opencanary_count = sum(1 for l in logs if l['source_honeypot'] == 'opencanary')

        summary_data = [
            ['Metric', 'Value'],
            ['Total Attack Logs', str(len(logs))],
            ['Unique Attacker IPs', str(unique_ips)],
            ['Attack Type Categories', str(len(attack_types_present))],
            ['Caught by Cowrie (SSH Honeypot)', str(cowrie_count)],
            ['Caught by OpenCanary (Multi-Service Honeypot)', str(opencanary_count)],
            ['Shell Sessions Captured', str(len(shell_sessions))],
        ]
        summary_table = Table(summary_data, colWidths=[3.2*inch, 1.8*inch])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#054e54')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 8),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#cccccc')),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f9f9f9')])
        ]))
        elements.append(summary_table)
        elements.append(Spacer(1, 0.3*inch))

        # ── Detailed Attack Logs (with Honeypot Source column) ──
        elements.append(Paragraph("DETAILED ATTACK LOGS", heading_style))
        if logs:
            display_logs = logs[:80]
            table_data = [['ID', 'Honeypot', 'Source IP', 'Type', 'Port', 'Timestamp']]
            for log in display_logs:
                table_data.append([
                    str(log['log_id']),
                    log['source_honeypot'] or '-',
                    log['attacker_ip'],
                    log['attack_type'][:12],
                    str(log['target_port'] or '-'),
                    log['timestamp'][:19]
                ])
            if len(logs) > 80:
                table_data.append(['...', '...', '...', '...', '...', f'+{len(logs)-80} more'])

            logs_table = Table(table_data, colWidths=[0.5*inch, 0.9*inch, 1.1*inch, 0.9*inch, 0.6*inch, 1.5*inch])
            logs_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#0d7e83')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 8),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 8),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dddddd')),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#fafafa')])
            ]))
            elements.append(logs_table)
        else:
            elements.append(Paragraph("No attack logs found matching the specified filters.", normal_style))
        elements.append(Spacer(1, 0.3*inch))

        # ── Shell Sessions & Commands ──
        elements.append(Paragraph("CAPTURED SHELL SESSIONS & COMMANDS", heading_style))
        if shell_sessions:
            for s in shell_sessions[:10]:
                session_info = f"""<b>Session #{s['session_id']}</b> — IP: <code>{s['attacker_ip']}</code> | 
                User: {s['username_used']} | Shell: {s['shell_type']} | Started: {s['start_time'][:19] if s['start_time'] else 'N/A'}"""
                elements.append(Paragraph(session_info, normal_style))
                if s['commands']:
                    cmd_data = [['#', 'Command', 'Timestamp']]
                    for i, c in enumerate(s['commands'], 1):
                        cmd_data.append([str(i), c['command_text'][:60], c['timestamp'][:19]])
                    cmd_table = Table(cmd_data, colWidths=[0.3*inch, 4*inch, 1.5*inch])
                    cmd_table.setStyle(TableStyle([
                        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#d4a574')),
                        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                        ('FONTSIZE', (0, 0), (-1, -1), 8),
                        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dddddd')),
                    ]))
                    elements.append(cmd_table)
                else:
                    elements.append(Paragraph("<i>No commands recorded for this session.</i>", normal_style))
                elements.append(Spacer(1, 0.15*inch))
        else:
            elements.append(Paragraph("No shell sessions captured for the specified filters.", normal_style))
        elements.append(Spacer(1, 0.2*inch))

        # ── Security Recommendations ──
        elements.append(Paragraph("SECURITY RECOMMENDATIONS", heading_style))
        if recommendations:
            for rec in recommendations:
                elements.append(Paragraph(f"<b>{rec['title']}</b>", normal_style))
                for item in rec['items']:
                    elements.append(Paragraph(f"• {item}", normal_style))
                elements.append(Spacer(1, 0.15*inch))
        else:
            elements.append(Paragraph("No specific recommendations — no qualifying attack types found in this dataset.", normal_style))

        elements.append(Spacer(1, 0.3*inch))
        footer_text = f"<i>This is an official forensic report generated by Honeypot Security System on {report_timestamp}. For official use only.</i>"
        elements.append(Paragraph(footer_text, normal_style))

        doc.build(elements)
        pdf_buffer.seek(0)
        filename = f"forensic_report_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf"

        return pdf_buffer.getvalue(), 200, {
            'Content-Type': 'application/pdf',
            'Content-Disposition': f'attachment; filename="{filename}"'
        }

    except Exception as e:
        print(f"ERROR generate_forensic_report: {e}")
        traceback.print_exc()
        return jsonify({'error': f'Error generating report: {str(e)}'}), 500

@app.errorhandler(404)
def not_found(e):
    return redirect(url_for('login')), 404

@app.errorhandler(500)
def server_error(e):
    return f"<h1>Server Error</h1><pre>{str(e)}</pre>", 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
