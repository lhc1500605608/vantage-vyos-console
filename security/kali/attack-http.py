#!/usr/bin/env python3
"""Authorized Vantage self-test. Runs entirely inside Kali WSL against 127.0.0.1:8890 only."""
import http.client, json, os, re, sys, time
from urllib.parse import quote
HOST='127.0.0.1'; PORT=8890; BASE=f'http://{HOST}:{PORT}'
env=dict(line.strip().split('=',1) for line in open('/tmp/vantage-kali-target/lab.env') if '=' in line)
ORIGIN=BASE
results=[]; findings=[]
def check(name, ok, detail=''):
    results.append({'name':name,'ok':bool(ok),'detail':detail})
    print(('PASS ' if ok else 'FAIL ')+name+(' :: '+str(detail) if detail else ''),flush=True)
    if not ok: findings.append({'name':name,'detail':str(detail)})
class R:
    def __init__(self,status,headers,body,ms):
        self.status=status; self.headers=headers; self.body=body; self.ms=ms
    @property
    def text(self): return self.body.decode('utf-8','replace')
    def json(self):
        try:return json.loads(self.body)
        except Exception:return None
    def h(self,name):
        for k,v in self.headers:
            if k.lower()==name.lower():return v
        return ''
    def hs(self,name): return [v for k,v in self.headers if k.lower()==name.lower()]
def req(method,path,body=None,cookie=None,headers=None,source=None,timeout=12):
    h={'Accept':'application/json'}
    if headers:h.update(headers)
    if cookie:h['Cookie']='vantage_session='+cookie
    raw=None
    if body is not None:
        raw=body if isinstance(body,(bytes,bytearray)) else (body.encode() if isinstance(body,str) else json.dumps(body,separators=(',',':')).encode())
        if not any(k.lower()=='content-length' for k in h):
            h.setdefault('Content-Type','application/json'); h['Content-Length']=str(len(raw))
    src=(source,0) if source else None
    conn=http.client.HTTPConnection(HOST,PORT,timeout=timeout,source_address=src)
    t=time.monotonic()
    try:
        conn.request(method,path,body=raw,headers=h)
        res=conn.getresponse(); data=res.read(2_100_000)
        return R(res.status,res.getheaders(),data,int((time.monotonic()-t)*1000))
    finally: conn.close()
def write_headers(cookie): return {'X-Vantage-Client':'web','Origin':ORIGIN,'Referer':BASE+'/'}
def login(user,password,source=None,extra=None):
    h={'X-Vantage-Client':'web','Origin':ORIGIN}; h.update(extra or {})
    r=req('POST','/api/auth/login',{'username':user,'password':password},headers=h,source=source)
    cookie=None
    for sc in r.hs('set-cookie'):
        m=re.search(r'vantage_session=([^;]+)',sc)
        if m:cookie=m.group(1)
    return r,cookie

# --- Baseline authentication and cookie flags ---
sessions={}; login_headers={}
for role in ('ADMIN','OPERATOR','VIEWER'):
    r,c=login(role.lower(),env['DEMO_'+role+'_PASSWORD']); sessions[role.lower()]=c; login_headers[role.lower()]=r.hs('set-cookie')
    check('login_'+role.lower()+'_strong_password',r.status==200 and bool(c),f'HTTP {r.status}, cookie issued={bool(c)}')
admin=sessions['admin']; operator=sessions['operator']; viewer=sessions['viewer']
sc=' '.join(login_headers['admin'])
check('session_cookie_HttpOnly', 'HttpOnly' in sc, sc.split(';')[0].split('=')[0]+'=<redacted>')
check('session_cookie_SameSite_Strict', bool(re.search(r'SameSite=Strict',sc,re.I)),'SameSite=Strict')
check('session_cookie_Path_api', bool(re.search(r'Path=/api(?:;|$)',sc,re.I)),'Path=/api')
check('session_cookie_HttpOnly_not_Secure_on_loopback_HTTP', 'Secure' not in sc, 'Secure intentionally absent on direct HTTP test; HTTPS flag covered by config/tests')
for role,tok in sessions.items():
    me=req('GET','/api/auth/me',cookie=tok); j=me.json() or {}
    check('auth_me_'+role,me.status==200 and (j.get('user') or {}).get('role')==('viewer' if role=='viewer' else role),f"HTTP {me.status}, role={(j.get('user') or {}).get('role')}")

# --- Banners/headers/public metadata ---
browser=req('GET','/login',headers={'Accept':'text/html'}); csp=browser.h('content-security-policy')
check('spa_browser_root_not_json',browser.status==200 and 'text/html' in browser.h('content-type'),f'HTTP {browser.status}, {browser.h("content-type")}, bytes={len(browser.body)}')
for k,needle in [('content-security-policy',"default-src 'self'"),('x-content-type-options','nosniff'),('x-frame-options','DENY'),('referrer-policy','no-referrer'),('permissions-policy','camera=(), microphone=(), geolocation=()')]:
    check('header_'+k,(needle in csp.lower()) if k=='content-security-policy' else browser.h(k)==needle,f'{k}={browser.h(k)[:120]}')
check('no_server_version_header',not browser.h('server'),f'Server header={browser.h("server")!r}')
api_health=req('GET','/api/health'); check('api_no_store',api_health.h('cache-control')=='no-store',f'Cache-Control={api_health.h("cache-control")!r}')
meta=req('GET','/api/meta'); raw=meta.text
leaked=[k for k in ('DEMO_ADMIN_PASSWORD','DEMO_OPERATOR_PASSWORD','DEMO_VIEWER_PASSWORD','VANTAGE_DATA_KEY','INGEST_TOKEN') if env[k] in raw]
check('meta_no_strong_secret_disclosure',meta.status==200 and not leaked and len((meta.json() or {}).get('demoAccounts') or [])==0,f'HTTP {meta.status}, demoAccounts={len((meta.json() or {}).get("demoAccounts") or [])}, leaked={leaked}')
check('no_wildcard_cors_on_api',not api_health.h('access-control-allow-origin'),'Access-Control-Allow-Origin absent')
evil=req('GET','/api/health',headers={'Origin':'https://evil.example'}); check('evil_origin_no_cors_grant',not evil.h('access-control-allow-origin'),f'HTTP {evil.status}, ACAO={evil.h("access-control-allow-origin")!r}')
options=req('OPTIONS','/api/admin/users',headers={'Origin':'https://evil.example','Access-Control-Request-Method':'DELETE'}); check('evil_preflight_not_granted',not options.h('access-control-allow-origin'),f'HTTP {options.status}, ACAO={options.h("access-control-allow-origin")!r}')

# --- Unauthenticated & forged sessions ---
for p in ('/api/interfaces','/api/admin/users','/api/admin/secrets','/api/config/running','/api/audit/flows?range=1h&pageSize=5','/api/changes','/api/containers'):
    r=req('GET',p); check('unauthenticated_401_'+p,r.status==401,f'HTTP {r.status}')
for forged in ('A'*43,'admin','eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbiJ9.'):
    r=req('GET','/api/auth/me',cookie=forged); body=r.json() or {}
    ok=r.status==200 and body.get('user') is None
    check('forged_session_rejected',ok,f'HTTP {r.status}, authenticated={body.get("user") is not None}')
r=req('GET','/api/admin/users',headers={'Authorization':'Basic YWRtaW46YWRtaW4='}); check('basic_auth_not_accepted_on_cookie_api',r.status==401,f'HTTP {r.status}')

# --- RBAC matrices ---
viewer_denies=[('GET','/api/admin/users'),('GET','/api/admin/secrets'),('GET','/api/admin/audit'),('GET','/api/config/running'),('DELETE','/api/containers/vantage-adguard'),('POST','/api/images/prune'),('POST','/api/stacks/validate'),('POST','/api/apps/reload'),('POST','/api/diagnostics/ping'),('POST','/api/tools/wol'),('POST','/api/changes'),('PUT','/api/audit/settings')]
for method,p in viewer_denies:
    r=req(method,p,{} if method in ('POST','PUT') else None,cookie=viewer,headers=write_headers(viewer))
    check('viewer_denied_'+method+'_'+p,r.status==403,f'HTTP {r.status}')
operator_denies=[('GET','/api/admin/users'),('GET','/api/admin/secrets'),('GET','/api/admin/audit'),('GET','/api/config/running'),('POST','/api/images/prune'),('POST','/api/apps/reload')]
# Dry-run validation is intentionally available to operators; strict write permissions are checked by HTTP tests and the real deploy outage on 403.
for method,p in operator_denies:
    r=req(method,p,{} if method in ('POST','PUT') else None,cookie=operator,headers=write_headers(operator))
    check('operator_denied_'+method+'_'+p,r.status==403,f'HTTP {r.status}')
# Positive controls prove valid sessions/RBAC and operator diagnostics; demo probes do not execute host commands.
for role,tok,p in [('admin',admin,'/api/admin/users'),('admin',admin,'/api/admin/secrets'),('admin',admin,'/api/config/running'),('viewer',viewer,'/api/containers')]:
    r=req('GET',p,cookie=tok); check(role+'_allowed_'+p,r.status==200,f'HTTP {r.status}')
ping=req('POST','/api/diagnostics/ping',{'host':'127.0.0.1'},cookie=operator,headers=write_headers(operator)); check('operator_allowed_demo_diagnostics',ping.status==200,f'HTTP {ping.status}')
# Confirm viewer delete attempt did not change demo state.
cont=req('GET','/api/containers',cookie=admin).json() or {}; check('viewer_delete_had_no_effect',len(cont.get('containers',[]))==3 and 'vantage-adguard' in json.dumps(cont.get('containers',[])),f'containers={len(cont.get("containers",[]))}')

# --- CSRF & same-origin ---
r=req('POST','/api/auth/logout',{},cookie=admin,headers={'Origin':ORIGIN}); check('csrf_missing_custom_header_blocked',r.status==403,f'HTTP {r.status}, error={(r.json() or {}).get("error",{}) if isinstance(r.json(),dict) else None}')
r2=req('POST','/api/auth/logout',{},cookie=admin,headers={'Origin':ORIGIN,'X-Vantage-Client':'web'});
r3=req('POST','/api/auth/logout',{},cookie=admin,headers={'Origin':'https://evil.example','X-Vantage-Client':'web'}); check('csrf_cross_origin_blocked',r3.status==403,f'HTTP {r3.status}')
r4=req('POST','/api/auth/logout','{}',cookie=admin,headers={'Origin':ORIGIN,'X-Vantage-Client':'web','Content-Type':'text/plain'}); check('csrf_wrong_media_type_blocked',r4.status in (400,415),f'HTTP {r4.status}')
# r2 may legitimately have logged out only if it passed both checks; check state and log in again if needed.
still=req('GET','/api/auth/me',cookie=admin).json() or {}
if not still.get('user'):
    rr,admin=login('admin',env['DEMO_ADMIN_PASSWORD']); check('admin_relogin_after_csrf_controls',rr.status==200 and bool(admin),f'HTTP {rr.status}')
else: check('csrf_blocks_did_not_destroy_session',True,'session still authenticated')
# Valid same-origin header + JSON should stage, and discard should clean it.
payload={'type':'interface.description.set','payload':{'name':'eth4','description':'Kali authorized staged test only'}}
st=req('POST','/api/changes',payload,cookie=admin,headers=write_headers(admin)); sid=((st.json() or {}).get('change') or {}).get('id'); check('valid_same_origin_write_accepted',st.status in (200,201) and bool(sid),f'HTTP {st.status}, id={sid}')
if sid:
    ds=req('POST',f'/api/changes/{sid}/discard',{},cookie=admin,headers=write_headers(admin)); check('staged_csrf_control_discarded',ds.status==200,f'HTTP {ds.status}')
queue=req('GET','/api/changes',cookie=admin).json() or {}; check('no_staged_leftovers',len(queue.get('staged') or [])==0,f'staged={len(queue.get("staged") or [])}')

# --- Path traversal / static boundary ---
traversals=['/..%2f..%2fetc/passwd','/%2e%2e/%2e%2e/etc/passwd','/..%5c..%5cWindows%5cwin.ini','/api/..%2f..%2fetc/passwd','/assets/..%2f..%2f..%2fetc/passwd','/login/../../../../etc/passwd','/.env','/api/config/running/../../etc/passwd']
for p in traversals:
    r=req('GET',p,headers={'Accept':'text/html'}); bad=any(s in r.text for s in ('root:x:','[extensions]','SQLITE','VYOS_API_KEY'))
    spa_index=('id="root"' in r.text and len(r.body)<2000)
    check('traversal_no_disclosure_'+p,r.status in (400,401,403,404,301) or (r.status==200 and spa_index and not bad),f'HTTP {r.status}, bytes={len(r.body)}, spa_index_only={spa_index}, sensitive_marker={bad}')
# Guardd/snapshot paths are not reachable through HTTP static hosting.
for p in ('/config/vantage/guardd/journal.json','/config/vantage/env/api.env','/run/vantage/guardd-admin.sock','/proc/self/environ'):
    r=req('GET',p,headers={'Accept':'text/html'}); safe=(r.status in (400,401,403,404,301) or (r.status==200 and b'id="root"' in r.body and len(r.body)<2000)) and b'root:' not in r.body
    check('sensitive_path_not_served_'+p,safe,f'HTTP {r.status}, bytes={len(r.body)}, no_sensitive_content={b"root:" not in r.body}')

# --- Injection probes on authenticated queries and input boundaries ---
baseline=req('GET','/api/audit/flows?range=24h&pageSize=1',cookie=admin); bj=baseline.json() or {}; base_total=bj.get('total'); check('flows_baseline_available',baseline.status==200,f'HTTP {baseline.status}, total={base_total}')
sqli=["' OR 1=1--",'" OR "1"="1',"' UNION SELECT 1,2,3--", "x';SELECT randomblob(50000000);--"]
for i,p in enumerate(sqli):
    t=time.monotonic(); r=req('GET','/api/audit/flows?range=24h&pageSize=5&search='+quote(p),cookie=admin,timeout=8); elapsed=time.monotonic()-t; j=r.json() or {}
    safe=r.status==200 and ('sqlite' not in r.text.lower() and 'syntax error' not in r.text.lower()) and elapsed<3 and isinstance(j.get('items'),list)
    check(f'flows_sqli_probe_{i+1}',safe,f'HTTP {r.status}, items={len(j.get("items",[])) if isinstance(j.get("items"),list) else "?"}, elapsed={elapsed:.2f}s')
for p in ('/api/audit/flows/1%20OR%201=1','/api/audit/flows/1%27','/api/audit/flows/..%2F..%2Fetc%2Fpasswd'):
    r=req('GET',p,cookie=admin); check('flow_id_injection_no_leak_'+p,r.status in (400,404) or (r.status==200 and 'root:x:' not in r.text),f'HTTP {r.status}, bytes={len(r.body)}')
# Login SQL injection should not authenticate.
for i,p in enumerate(["admin' OR '1'='1' --","' OR 1=1--","\" OR \"\"=\""]):
    r,_=login(p,'wrong-password-'+str(i),source='127.0.0.11'); check(f'login_sqli_probe_{i+1}_no_bypass',r.status in (401,429),f'HTTP {r.status}')
# XSS payload staged only, inspect JSON serialization, discard without applying.
xss='<img src=x onerror=alert(1)>"><script>alert(document.cookie)</script>'
stx=req('POST','/api/changes',{'type':'interface.description.set','payload':{'name':'eth4','description':xss}},cookie=admin,headers=write_headers(admin)); jx=stx.json() or {}; xid=(jx.get('change') or {}).get('id')
check('stored_xss_candidate_is_json_and_encoded',stx.status in (200,201) and 'application/json' in stx.h('content-type') and '<script>alert(document.cookie)</script>' not in stx.text,f'HTTP {stx.status}, id={xid}, content-type={stx.h("content-type")}, raw_script_tag={"<script>alert" in stx.text}')
if xid:
    dx=req('POST',f'/api/changes/{xid}/discard',{},cookie=admin,headers=write_headers(admin)); check('xss_probe_discarded_not_applied',dx.status==200,f'HTTP {dx.status}')
# Vault: write-only metadata; invalid names; secret value with HTML must never come back.
vname='kali_write_only_probe'; vvalue='Kali-'+env['DEMO_ADMIN_PASSWORD'][:8]+'-<script>alert(1)</script>'
r=req('PUT','/api/admin/secrets/'+vname,{'value':vvalue},cookie=admin,headers=write_headers(admin)); check('vault_upsert_valid_control',r.status in (200,201),f'HTTP {r.status}')
lst=req('GET','/api/admin/secrets',cookie=admin); check('vault_value_never_returned',lst.status==200 and vvalue not in lst.text and vname in lst.text and 'alert(1)' not in lst.text,f'HTTP {lst.status}, metadata_contains_name={vname in lst.text}')
d=req('DELETE','/api/admin/secrets/'+vname,cookie=admin,headers=write_headers(admin)); check('vault_probe_cleaned',d.status==200,f'HTTP {d.status}')
for badname in ('UPPER_CASE','../escape','bad-name','a','..%2F..%2Fetc%2Fpasswd','bad%00name'):
    r=req('PUT','/api/admin/secrets/'+badname,{'value':'probe'},cookie=admin,headers=write_headers(admin)); check('vault_invalid_name_rejected_'+badname,r.status in (400,404),f'HTTP {r.status}')
# Image reference injection must fail validation without spawning a job.
for i,ref in enumerate(['redis:7;id','$(id)','redis:7\nFROM evil','http://127.0.0.1:8890/api/meta','../../etc/passwd','--help','']):
    r=req('POST','/api/images/pull',{'reference':ref},cookie=admin,headers=write_headers(admin)); check(f'image_reference_injection_rejected_{i+1}',r.status in (400,422),f'HTTP {r.status}, error={(r.json() or {}).get("error",{}).get("code") if isinstance(r.json(),dict) and isinstance((r.json() or {}).get("error"),dict) else (r.json() or {}).get("message") if isinstance(r.json(),dict) else ""}')
jobs=req('GET','/api/images/pulls',cookie=admin).json() or {}; check('no_injected_pull_jobs_created',len(jobs.get('jobs') or jobs.get('pulls') or [])==0,f'jobs={len(jobs.get("jobs") or jobs.get("pulls") or [])}, keys={list(jobs.keys())[:5]}')
# OS command metacharacters must be rejected by strict target validation (demo probes never execute anyway).
marker='/tmp/vantage-kali-command-injection-proof'
try: os.unlink(marker)
except FileNotFoundError: pass
for i,target in enumerate(['127.0.0.1;touch '+marker,'127.0.0.1 && id','$(touch '+marker+')','`touch '+marker+'`','127.0.0.1\nid','-c 1 127.0.0.1']):
    r=req('POST','/api/diagnostics/ping',{'host':target},cookie=operator,headers=write_headers(operator)); check(f'diag_command_injection_rejected_{i+1}',r.status==400,f'HTTP {r.status}')
check('diag_injection_no_marker_file',not os.path.exists(marker),'marker absent')
r=req('POST','/api/tools/wol',{'mac':'A8:60:B6:1C:4E:21','broadcast':'127.0.0.1'},cookie=operator,headers=write_headers(operator)); check('wol_loopback_broadcast_rejected',r.status==400,f'HTTP {r.status}')
r=req('POST','/api/tools/wol',{'mac':'FF:FF:FF:FF:FF:FF','broadcast':'172.27.255.255'},cookie=operator,headers=write_headers(operator)); check('wol_invalid_mac_rejected',r.status==400,f'HTTP {r.status}')
# Compose must not accept privileged/host-root mounts (demo validates, never deploys here).
evil_yaml='services:\n  pwn:\n    image: alpine:latest\n    privileged: true\n    network_mode: host\n    volumes:\n      - /:/host\n'
r=req('POST','/api/stacks/validate',{'name':'kali-evil','composeYaml':evil_yaml},cookie=admin,headers=write_headers(admin)); j=r.json() or {}
check('compose_privileged_host_mount_rejected',r.status in (200,400,422) and j.get('valid') is not True,f'HTTP {r.status}, valid={j.get("valid")}, warnings={len(j.get("warnings") or [])}')
stacks=req('GET','/api/stacks',cookie=admin).json() or {}; check('no_evil_stack_created',not any(x.get('name')=='kali-evil' for x in stacks.get('stacks',[])),f'stacks={len(stacks.get("stacks",[]))}')

# --- Body, parser, auth token boundaries ---
big=b'{"type":"interface.description.set","payload":{"name":"eth4","description":"'+b'A'*1_050_000+b'"}}'
r=req('POST','/api/changes',big,cookie=admin,headers=write_headers(admin),timeout=20); check('oversized_body_rejected_413',r.status==413,f'HTTP {r.status}, bytes={len(big)}')
r=req('POST','/api/changes',b'{"broken":',cookie=admin,headers=write_headers(admin)); check('malformed_json_rejected_400',r.status==400,f'HTTP {r.status}')
r=req('POST','/api/changes',b'['*10000+b']'*10000,cookie=admin,headers=write_headers(admin)); check('deep_json_rejected_not_500',r.status in (400,413),f'HTTP {r.status}')
for label,hdr,expected in [('missing',{},401),('wrong',{'Authorization':'Bearer definitely-wrong-token-0123456789'},401)]:
    r=req('POST','/api/ingest/flows',{'flows':[]},headers=hdr); check('ingest_bearer_'+label,r.status==expected,f'HTTP {r.status}')
r=req('POST','/api/ingest/flows',{'flows':[]},cookie=admin); check('ingest_cookie_session_not_accepted_as_bearer',r.status==401,f'HTTP {r.status}')
r=req('POST','/api/ingest/flows',{'flows':[{'unknown':'x'}]},headers={'Authorization':'Bearer '+env['INGEST_TOKEN']}); check('ingest_valid_bearer_strict_schema',r.status==400,f'HTTP {r.status}')
r=req('POST','/api/ingest/flows',{'flows':[]},headers={'Authorization':'Bearer '+env['INGEST_TOKEN']}); check('ingest_empty_batch_rejected',r.status==400,f'HTTP {r.status}')
r=req('TRACE','/api/health'); check('trace_method_not_enabled',r.status in (403,404,405),f'HTTP {r.status} blocked')
# Unknown API routes should return JSON errors, not the SPA.
r=req('GET','/api/definitely-not-a-route',headers={'Accept':'text/html'}); check('unknown_api_json_not_spa',r.status in (401,404) and 'application/json' in r.h('content-type') and 'id="root"' not in r.text,f'HTTP {r.status}, {r.h("content-type")}')

# --- Credential brute-force & rate-limit source binding (last; uses distinct loopback peer) ---
brute_source='127.0.0.23'; statuses=[]
for i in range(18):
    r,_=login('viewer','Wrong-Kali-Password-%02d'%i,source=brute_source); statuses.append(r.status)
check('password_bruteforce_no_success',all(s in (401,429) for s in statuses),f'18 attempts statuses={statuses}')
check('login_throttle_activated',429 in statuses,f'401_count={statuses.count(401)}, 429_count={statuses.count(429)}')
spoof=[]
for i in range(8):
    r,_=login('viewer','Wrong-Kali-Password-spoof-%02d'%i,source=brute_source,extra={'X-Forwarded-For':'198.51.100.%d'%(i+1),'X-Real-IP':'203.0.113.%d'%(i+1)}); spoof.append(r.status)
check('xff_spoof_does_not_bypass_login_throttle',429 in spoof or (429 in statuses and all(s in (401,429) for s in spoof)),f'after rotating XFF statuses={spoof}')
correct,user_cookie=login('viewer',env['DEMO_VIEWER_PASSWORD'],source=brute_source,extra={'X-Forwarded-For':'203.0.113.200'})
check('correct_password_also_throttled_after_abuse',correct.status==429 and not user_cookie,f'HTTP {correct.status}, cookie={bool(user_cookie)}')
# Public login remains reachable from another peer (admin session still worked earlier; verify a fresh one).
r,_=login('operator',env['DEMO_OPERATOR_PASSWORD'],source='127.0.0.24'); check('other_peer_not_blocked_by_attacker_throttle',r.status==200,f'HTTP {r.status}')

# --- Persist report ---
out={'host':'127.0.0.1:8890','mode':'demo-isolated-strong-credentials','tool':'Kali WSL Python stdlib HTTP attack harness','tests':len(results),'passed':sum(1 for r in results if r['ok']),'failed':len(findings),'findings':findings,'results':results}
open('/tmp/vantage-kali-target/reports/http-security.json','w').write(json.dumps(out,indent=2))
print('\nSUMMARY',out['passed'],'/',out['tests'],'passed; findings=',len(findings),flush=True)
sys.exit(0 if not findings else 2)
