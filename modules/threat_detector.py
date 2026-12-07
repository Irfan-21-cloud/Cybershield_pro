import re
IP_RE=r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
def analyze_log(text):
 low=text.lower(); m=re.search(IP_RE,text); ip=m.group(0) if m else 'Unknown'; failed=len(re.findall(r'failed|failure|invalid|denied',low))
 if 'brute force' in low or failed>=8: return {'ip':ip,'event_type':'Brute Force','description':'Repeated authentication failures indicate a possible brute-force pattern.','severity':'Critical','risk_score':95,'source':'Log Analyzer'}
 if 'port scan' in low or 'nmap' in low or 'scanned multiple ports' in low: return {'ip':ip,'event_type':'Port Scan','description':'Multiple ports were scanned; review the source and target system.','severity':'High','risk_score':78,'source':'Log Analyzer'}
 if failed>=3: return {'ip':ip,'event_type':'Failed Login','description':'Several failed authentication attempts were detected.','severity':'Medium','risk_score':52,'source':'Log Analyzer'}
 if 'suspicious' in low or 'unusual' in low: return {'ip':ip,'event_type':'Suspicious Activity','description':'The event contains suspicious or unusual activity indicators.','severity':'Medium','risk_score':58,'source':'Log Analyzer'}
 return {'ip':ip,'event_type':'Informational Event','description':'No high-confidence threat rule was triggered.','severity':'Low','risk_score':15,'source':'Log Analyzer'}
