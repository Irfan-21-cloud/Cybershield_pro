import os
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,Table,TableStyle
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
def create_report(db,report_dir):
 fn='CyberShield_Report.pdf'; path=os.path.join(report_dir,fn); styles=getSampleStyleSheet(); doc=SimpleDocTemplate(path,pagesize=A4,rightMargin=40,leftMargin=40,topMargin=40,bottomMargin=40)
 story=[Paragraph('CyberShield Security Assessment Report',styles['Title']),Spacer(1,12),Paragraph('Defensive Mini-SOC monitoring report generated from the local project database.',styles['BodyText']),Spacer(1,15)]
 rows=[['Metric','Value'],['Total Events',db.execute('SELECT COUNT(*) FROM security_events').fetchone()[0]],['Critical Threats',db.execute("SELECT COUNT(*) FROM security_events WHERE severity='Critical'").fetchone()[0]],['High Threats',db.execute("SELECT COUNT(*) FROM security_events WHERE severity='High'").fetchone()[0]],['Medium Threats',db.execute("SELECT COUNT(*) FROM security_events WHERE severity='Medium'").fetchone()[0]],['Tracked IPs',db.execute('SELECT COUNT(*) FROM ip_addresses').fetchone()[0]]]
 t=Table(rows,colWidths=[230,120]); t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#23345f')),('TEXTCOLOR',(0,0),(-1,0),colors.white),('GRID',(0,0),(-1,-1),.5,colors.grey),('PADDING',(0,0),(-1,-1),7)])); story += [t,Spacer(1,18),Paragraph('Top Threat Events',styles['Heading2'])]
 tr=[['Type','Severity','Count']]+[[r['event_type'],r['severity'],r['c']] for r in db.execute('SELECT event_type,severity,COUNT(*) c FROM security_events GROUP BY event_type,severity ORDER BY c DESC LIMIT 10')]
 t2=Table(tr,colWidths=[230,100,70]); t2.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#23345f')),('TEXTCOLOR',(0,0),(-1,0),colors.white),('GRID',(0,0),(-1,-1),.5,colors.grey),('PADDING',(0,0),(-1,-1),6)])); story += [t2,Spacer(1,18),Paragraph('Recommendations',styles['Heading2']),Paragraph('Review repeated authentication failures, investigate high-risk sources, disable unnecessary services, and keep systems patched. Perform scans only on authorized assets.',styles['BodyText'])]; doc.build(story); return fn
