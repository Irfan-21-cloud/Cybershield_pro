import os, sqlite3
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from database.db import init_db, get_db
from modules.threat_detector import analyze_log
from modules.network_scanner import run_nmap_scan, is_nmap_available, get_nmap_path
from modules.report_generator import create_report

BASE_DIR=os.path.dirname(os.path.abspath(__file__))
DB_PATH=os.path.join(BASE_DIR,'database','cybershield.db')
REPORT_DIR=os.path.join(BASE_DIR,'reports'); os.makedirs(REPORT_DIR,exist_ok=True)
app=Flask(__name__); app.secret_key=os.environ.get('SECRET_KEY','CHANGE_THIS_SECRET_KEY'); init_db(DB_PATH)
def db(): return get_db(DB_PATH)
def logged(): return 'user_id' in session
@app.context_processor
def inject():
    u=None
    if session.get('user_id'):
        c=db(); u=c.execute('SELECT id,username,role FROM users WHERE id=?',(session['user_id'],)).fetchone(); c.close()
    return {'current_user':u}
@app.route('/')
def index(): return redirect(url_for('dashboard' if logged() else 'login'))
@app.route('/login',methods=['GET','POST'])
def login():
    if request.method=='POST':
        username=request.form.get('username','').strip(); password=request.form.get('password','')
        c=db(); u=c.execute('SELECT * FROM users WHERE username=?',(username,)).fetchone(); c.close()
        if u and check_password_hash(u['password_hash'],password): session.clear(); session['user_id']=u['id']; session['role']=u['role']; return redirect(url_for('dashboard'))
        flash('Invalid username or password.','danger')
    return render_template('login.html')
@app.route('/logout')
def logout(): session.clear(); return redirect(url_for('login'))
@app.route('/dashboard')
def dashboard():
    if not logged(): return redirect(url_for('login'))
    c=db(); stats={k:c.execute(q).fetchone()['c'] for k,q in {
      'events':'SELECT COUNT(*) c FROM security_events','critical':"SELECT COUNT(*) c FROM security_events WHERE severity='Critical'",'high':"SELECT COUNT(*) c FROM security_events WHERE severity='High'",'new_alerts':"SELECT COUNT(*) c FROM alerts WHERE status='New'",'ips':'SELECT COUNT(*) c FROM ip_addresses','scans':'SELECT COUNT(*) c FROM network_scans'}.items()}; recent=c.execute('SELECT * FROM security_events ORDER BY id DESC LIMIT 8').fetchall(); c.close(); return render_template('dashboard.html',stats=stats,recent=recent)
@app.route('/events')
def events():
    if not logged(): return redirect(url_for('login'))
    c=db(); rows=c.execute('SELECT * FROM security_events ORDER BY id DESC').fetchall(); c.close(); return render_template('events.html',events=rows)
@app.route('/alerts',methods=['GET','POST'])
def alerts():
    if not logged(): return redirect(url_for('login'))
    c=db()
    if request.method=='POST': c.execute("UPDATE alerts SET status='Resolved' WHERE id=?",(request.form.get('alert_id'),)); c.commit()
    rows=c.execute('SELECT * FROM alerts ORDER BY id DESC').fetchall(); c.close(); return render_template('alerts.html',alerts=rows)
@app.route('/ips')
def ips():
    if not logged(): return redirect(url_for('login'))
    c=db(); rows=c.execute('SELECT * FROM ip_addresses ORDER BY risk_score DESC').fetchall(); c.close(); return render_template('ips.html',ips=rows)

def record(raw):
    r=analyze_log(raw); c=db(); c.execute('INSERT INTO security_events(timestamp,ip_address,event_type,description,severity,risk_score,status,source) VALUES(datetime(\'now\'),?,?,?,?,?,?,?)',(r['ip'],r['event_type'],r['description'],r['severity'],r['risk_score'],'New',r['source'])); eid=c.execute('SELECT last_insert_rowid() id').fetchone()['id']
    if r['severity'] in ('High','Critical'): c.execute("INSERT INTO alerts(timestamp,event_id,title,severity,description,status) VALUES(datetime('now'),?,?,?,?,?)",(eid,r['event_type'],r['severity'],r['description'],'New'))
    if r['ip']!='Unknown':
        old=c.execute('SELECT id FROM ip_addresses WHERE ip_address=?',(r['ip'],)).fetchone()
        if old: c.execute("UPDATE ip_addresses SET event_count=event_count+1,risk_score=MAX(risk_score,?),last_seen=datetime('now') WHERE id=?",(r['risk_score'],old['id']))
        else: c.execute("INSERT INTO ip_addresses(ip_address,event_count,risk_score,last_seen) VALUES(?,?,?,datetime('now'))",(r['ip'],1,r['risk_score']))
    c.commit(); c.close(); return r
@app.route('/logs',methods=['GET','POST'])
def logs():
    if not logged(): return redirect(url_for('login'))
    result=None
    if request.method=='POST':
        raw=request.form.get('log','').strip()
        if raw: result=record(raw); flash(f"Analysis complete: {result['event_type']} / {result['severity']}",'success')
    return render_template('logs.html',result=result)
@app.route('/logs/upload',methods=['POST'])
def upload_log():
    if not logged(): return redirect(url_for('login'))
    f=request.files.get('logfile')
    if not f or not f.filename or not f.filename.lower().endswith(('.log','.txt')): flash('Choose a .log or .txt file.','danger'); return redirect(url_for('logs'))
    raw=f.read().decode('utf-8','ignore')[:2000000]; count=sum(1 for x in raw.splitlines() if x.strip())
    for line in raw.splitlines():
        if line.strip(): record(line)
    flash(f'Processed {count} log lines.','success'); return redirect(url_for('events'))
@app.route('/scanner',methods=['GET','POST'])
def scanner():
    if not logged(): return redirect(url_for('login'))
    result=error=None
    if request.method=='POST':
        try:
            target=request.form.get('target','').strip(); result=run_nmap_scan(target); c=db(); c.execute('INSERT INTO network_scans(target,timestamp,result,ports_found) VALUES(?,datetime(\'now\'),?,?)',(target,result['raw'],len(result['ports']))); c.commit(); c.close()
        except Exception as e: error=str(e)
    c=db(); history=c.execute('SELECT * FROM network_scans ORDER BY id DESC LIMIT 10').fetchall(); c.close(); return render_template('scanner.html',result=result,error=error,history=history,nmap_available=is_nmap_available(),nmap_path=get_nmap_path())
@app.route('/scan-history')
def scan_history():
    if not logged(): return redirect(url_for('login'))
    c=db(); rows=c.execute('SELECT * FROM network_scans ORDER BY id DESC').fetchall(); c.close(); return render_template('scan_history.html',scans=rows)
@app.route('/reports',methods=['GET','POST'])
def reports():
    if not logged(): return redirect(url_for('login'))
    c=db()
    if request.method=='POST':
        fn=create_report(c,REPORT_DIR); c.execute('INSERT INTO reports(filename,created_at) VALUES(?,datetime(\'now\'))',(fn,)); c.commit(); c.close(); return send_file(os.path.join(REPORT_DIR,fn),as_attachment=True)
    rows=c.execute('SELECT * FROM reports ORDER BY id DESC').fetchall(); c.close(); return render_template('reports.html',reports=rows)
@app.route('/api/stats')
def api_stats():
    if not logged(): return jsonify(error='unauthorized'),401
    c=db(); sev={r['severity']:r['c'] for r in c.execute('SELECT severity,COUNT(*) c FROM security_events GROUP BY severity')}; typ={r['event_type']:r['c'] for r in c.execute('SELECT event_type,COUNT(*) c FROM security_events GROUP BY event_type ORDER BY c DESC LIMIT 6')}; c.close(); return jsonify(severity=sev,types=typ)
@app.route('/demo-data')
def demo_data():
    if not logged(): return redirect(url_for('login'))
    for s in ['192.168.1.20 failed login from ssh','192.168.1.20 failed login invalid password','192.168.1.20 failed login invalid password','192.168.1.50 brute force authentication attack','10.0.0.15 nmap port scan detected','10.0.0.15 scanned multiple ports','192.168.1.70 unusual login activity','192.168.1.50 failed login failed login failed login failed login']: record(s)
    flash('Demo threat dataset loaded.','success'); return redirect(url_for('dashboard'))
@app.route('/users',methods=['GET','POST'])
def users():
    if not logged() or session.get('role')!='admin': flash('Administrator access required.','danger'); return redirect(url_for('dashboard'))
    c=db()
    if request.method=='POST':
        try: c.execute('INSERT INTO users(username,password_hash,role) VALUES(?,?,?)',(request.form.get('username','').strip(),generate_password_hash(request.form.get('password','')),request.form.get('role','analyst'))); c.commit(); flash('User created.','success')
        except sqlite3.IntegrityError: flash('Username already exists.','danger')
    rows=c.execute('SELECT id,username,role,created_at FROM users ORDER BY id').fetchall(); c.close(); return render_template('users.html',users=rows)
@app.route('/settings')
def settings():
    if not logged(): return redirect(url_for('login'))
    return render_template('settings.html')
if __name__=='__main__': app.run(debug=True)
