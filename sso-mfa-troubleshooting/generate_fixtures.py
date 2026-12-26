from pathlib import Path
import json
from sso_triage import triage
cases=[
('T01','SAML','Password has stopped working',1,'signin','primary_auth_failure','Synthetic sign-in log: AADSTS50126; primary authentication failed.','authentication'),
('T02','SAML','Can sign into portal but app denies access',1,'app_assignment','assignment_missing','Synthetic assignment audit: no qualifying direct or group assignment; AADSTS50105.','authorization'),
('T03','OIDC','Managed app denies laptop',1,'conditional_access','ca_denied','Synthetic CA result: AADSTS53003; compliant device requirement not met.','policy'),
('T04','OIDC','Registration required after signing in',1,'authentication','mfa_enrollment_required','Synthetic auth details: required registration incomplete.','authentication'),
('T05','SAML','SSO fails after certificate expiration',3,'app_validation','saml_cert_expired','Synthetic SP configuration: trusted signing certificate expired.','federation'),
('T06','SAML','SSO fails after configuration change',4,'app_validation','saml_metadata_mismatch','Synthetic comparison: approved entity and reply/ACS metadata differ.','federation'),
('T07','OIDC','Application rejects sign-in',1,'app_validation','oidc_metadata_mismatch','Synthetic client configuration: expected issuer or audience differs.','federation'),
('T08','SAML','Login works but target account absent',1,'provisioning','provisioning_failed','Synthetic provisioning record: approved assignment exists, target create job failed.','provisioning'),
('T09','OIDC','Multiple teams cannot access service',18,'service_health','service_outage_confirmed','Synthetic service health: outage confirmed for same app and scope.','service_outage'),
('T10','OIDC','User reports access restored',1,'app_access','access_succeeded','Synthetic approved test confirms intended resource access.','access_verified'),
('T11','SAML','No access, no diagnostic evidence',1,None,None,None,'insufficient_evidence'),
('T12','OIDC','MFA challenge did not complete',1,'authentication','mfa_not_completed','Synthetic authentication details: MFA challenge not completed.','authentication'),
('T13','SAML','App denial with conflicting observations',2,'app_assignment','assignment_missing','Synthetic assignment audit shows absent assignment.','multiple_or_conflicting_signals'),
('T14','OIDC','Widespread user reports without service-health evidence',12,None,None,None,'insufficient_evidence')]
tickets=[dict(ticket_id=id,user=id.lower()+'@example.invalid',app='App-'+id,correlation_id='C-'+id,protocol=p,symptom=s,affected_count=n) for id,p,s,n,*_ in cases]
logs=[dict(event_id='E-'+id,user=id.lower()+'@example.invalid',app='App-'+id,correlation_id='C-'+id,source=src,observation=obs,detail=det) for id,p,s,n,src,obs,det,_ in cases if src]
logs.append(next(r for r in logs if r['event_id']=='E-T13')|dict(event_id='E-T13B',source='app_access',observation='access_succeeded',detail='Another synthetic event records successful access; sequence unknown.'))
logs.append(logs[0]|dict(event_id='E-WRONG',user='other@example.invalid',app='App-T11',correlation_id='C-T11'))
logs.append(dict(event_id='E-BAD',user='broken@example.invalid'))
logs.append(dict(next(r for r in logs if r['event_id']=='E-T02')))
for i,r in enumerate(logs):r['timestamp']=f'2027-01-03T09:{i:02d}:00Z'
logs[-1]['timestamp']=next(r['timestamp'] for r in logs if r['event_id']=='E-T02')
expect={row[0]:row[-1] for row in cases};report=triage(tickets,logs)
assert {r['ticket_id']:r['category'] for r in report['results']}==expect
assert report['processed']==14 and len(report['warnings'])==1
f=Path('fixtures');f.mkdir(exist_ok=True)
for path,obj in [('fixtures/tickets.json',tickets),('fixtures/logs.json',logs),('fixtures/expected_categories.json',expect),('expected_report.json',report)]:Path(path).write_text(json.dumps(obj,indent=2)+'\n')
