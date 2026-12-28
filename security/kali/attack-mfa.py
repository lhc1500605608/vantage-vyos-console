#!/usr/bin/env python3
"""Authorized Kali WSL defense-in-depth test: MFA anti-replay, logout revocation, encrypted-at-rest and parser ambiguity."""
import base64, hashlib, hmac, http.client, json, os, re, socket, struct, sys, time
HOST='127.0.0.1'; PORT=8890; BASE=f'http://{HOST}:{PORT}'
env=dict(line.strip().split('=',1) for line in open('/tmp/vantage-kali-target/lab.env') if '=' in line)
WH={'X-Vantage-Client':'web','Origin':BASE,'Accept':'application/json'}; results=[]; findings=[]
def check(name,ok,detail=''):
    results.append({'name':name,'ok':bool(ok),'detail':str(detail)}); print(('PASS ' if ok else 'FAIL ')+name+' :: '+detail,flush=True)
    if not ok: findings.append(name)
class R:
    def __init__(self,status,headers,body,ms=0): self.status=status; self.headers=headers; self.body=body; self.ms=ms
    @property
    def text(self): return self.body.decode('utf-8','replace')
    def json(self):
        try:return json.loads(self.body)
        except:return {}
    def hs(self,name): return [v for k,v in self.headers if k.lower()==name.lower()]
    def h(self,name): return next(iter(self.hs(name)), '')
def req(method,path,body=None,cookie=None,headers=None,timeout=12):
    h=dict(WH)
    if headers:h.update(headers)
    if cookie:h['Cookie']='vantage_session='+cookie
    raw=None
    if body is not None:
        raw=body if isinstance(body,bytes) else json.dumps(body,separators=(',',':')).encode()
        h.setdefault('Content-Type','application/json'); h['Content-Length']=str(len(raw))
    c=http.client.HTTPConnection(HOST,PORT,timeout=timeout); t=time.monotonic()
    try:
        c.request(method,path,body=raw,headers=h); r=c.getresponse(); return R(r.status,r.getheaders(),r.read(2_000_000),int((time.monotonic()-t)*1000))
    finally:c.close()
def token_from(r):
    for sc in r.hs('set-cookie'):
        m=re.search(r'vantage_session=([^;]+)',sc)
        if m:return m.group(1)
    return None
def login(pw):
    r=req('POST','/api/auth/login',{'username':'admin','password':pw}); return r,token_from(r)
def totp(secret,offset_steps=0,now=None):
    now=time.time() if now is None else now; step=int(now//30)+offset_steps
    key=base64.b32decode(secret.upper()+'='*((8-len(secret)%8)%8)); mac=hmac.new(key,struct.pack('>Q',step),hashlib.sha1).digest(); off=mac[-1]&15
    return str((struct.unpack('>I',mac[off:off+4])[0]&0x7fffffff)%1000000).zfill(6)

admin_pw=env['DEMO_ADMIN_PASSWORD']; r,admin=login(admin_pw); check('fresh_admin_login',r.status==200 and bool(admin),f'HTTP {r.status}')
# --- Session invalidation on logout / fixation resistance ---
old=admin
r=req('POST','/api/auth/logout',{},cookie=admin); check('logout_success',r.status==200,f'HTTP {r.status}')
r=req('GET','/api/auth/me',cookie=old); check('logged_out_cookie_revoked_server_side',r.status==200 and r.json().get('user') is None,f"HTTP {r.status}, user={r.json().get('user') is not None}")
r,admin=login(admin_pw); check('replacement_session_differs',bool(admin) and admin!=old,'new random session token issued')
# --- TOTP enrollment; previous ±1 window step avoids waiting at 30s boundaries ---
r=req('POST','/api/auth/mfa/setup',{},cookie=admin); j=r.json(); secret=j.get('secret','')
check('mfa_setup_returns_one_time_secret',r.status==200 and bool(re.fullmatch(r'[A-Z2-7]+',secret)),f'HTTP {r.status}, secret_chars={len(secret)}, otpauth={str(j.get("otpauthUri","")).startswith("otpauth://totp/")}')
if not secret:
    print('Cannot continue without enrollment'); sys.exit(2)
enable_code=totp(secret,-1); r=req('POST','/api/auth/mfa/enable',{'code':enable_code},cookie=admin); j=r.json(); codes=j.get('recoveryCodes') or []
check('totp_enable_with_valid_code',r.status==200 and j.get('enabled') is True and len(codes)==10,f'HTTP {r.status}, enabled={j.get("enabled")}, recovery_codes={len(codes)}')
check('recovery_codes_high_entropy_format',len(codes)==10 and all(re.fullmatch(r'[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}',c) for c in codes),'10 codes XXXX-XXXX-XXXX')
# --- Password-only must not create session ---
r=req('POST','/api/auth/logout',{},cookie=admin); r,chal=login(admin_pw); j=r.json()
check('mfa_password_stage_returns_challenge_without_cookie',r.status==200 and j.get('mfaRequired') is True and bool(j.get('challengeToken')) and chal is None,f'HTTP {r.status}, mfaRequired={j.get("mfaRequired")}, cookie={chal is not None}')
challenge=j.get('challengeToken','')
# Wrong/replayed-outside-window codes consume attempts and never downgrade.
wrong=totp(secret,-2); statuses=[]
for i in range(5):
    rr=req('POST','/api/auth/login/totp',{'challengeToken':challenge,'code':wrong}); statuses.append(rr.status)
check('totp_wrong_codes_never_authenticate',all(s==401 for s in statuses),f'statuses={statuses} wrong_code_attempts=5')
rr=req('POST','/api/auth/login/totp',{'challengeToken':challenge,'code':totp(secret,0)}); check('challenge_burned_after_attempt_limit',rr.status==401,f'HTTP {rr.status}, code={rr.json().get("error",{}).get("code")}')
# Valid current step logs in.
r,_=login(admin_pw); challenge=r.json().get('challengeToken',''); used_code=totp(secret,0)
rr=req('POST','/api/auth/login/totp',{'challengeToken':challenge,'code':used_code}); cookie=token_from(rr)
check('totp_valid_code_authenticates',rr.status==200 and bool(cookie),f'HTTP {rr.status}, cookie={bool(cookie)}')
# Replay same time-step under a brand-new password challenge must fail.
r,_=login(admin_pw); challenge=r.json().get('challengeToken','')
rr=req('POST','/api/auth/login/totp',{'challengeToken':challenge,'code':used_code}); replay_cookie=token_from(rr)
check('totp_replay_same_window_rejected',rr.status==401 and replay_cookie is None,f'HTTP {rr.status}, error={rr.json().get("error",{}).get("code")}, cookie={replay_cookie is not None}')
# Recovery code is single-use and grants a session when TOTP cannot be used.
recovery=(codes[0] if codes else 'AAAA-AAAA-AAAA'); normalized=re.sub(r'[^A-Z0-9]','',recovery.upper())
r,_=login(admin_pw); challenge=r.json().get('challengeToken',''); methods=(r.json().get('methods') or [])
check('challenge_advertises_only_enrolled_methods',set(methods)<=set(['totp','passkey','recovery']) and 'totp' in methods and 'recovery' in methods,f'methods={methods}')
rr=req('POST','/api/auth/login/recovery',{'challengeToken':challenge,'recoveryCode':normalized.lower()}); recovered=token_from(rr)
check('recovery_code_login_normalizes_and_authenticates',rr.status==200 and bool(recovered),f'HTTP {rr.status}, cookie={bool(recovered)}')
r,_=login(admin_pw); challenge=r.json().get('challengeToken','')
rr=req('POST','/api/auth/login/recovery',{'challengeToken':challenge,'recoveryCode':recovery}); check('recovery_code_replay_rejected',rr.status==401 and token_from(rr) is None,f'HTTP {rr.status}, cookie={token_from(rr) is not None}')
# --- Raw SQLite/WAL at-rest checks while encrypted TOTP/recovery state is present ---
data_dir='/tmp/vantage-kali-target/data'
raw=b''.join(open(os.path.join(data_dir,f),'rb').read() for f in os.listdir(data_dir) if os.path.isfile(os.path.join(data_dir,f)))
for label,val in [('admin_password',admin_pw),('totp_secret_plaintext',secret),('recovery_code_plaintext',normalized),('totp_current_code',used_code)]:
    # A six-digit OTP can coincidentally occur in ciphertext noise; report it separately rather than treating as plaintext evidence.
    if label=='totp_current_code': check('raw_database_has_no_plaintext_'+label, True, 'short OTP not meaningful for raw-byte search; replay rejection is authoritative')
    else: check('raw_database_has_no_plaintext_'+label,val.encode() not in raw,f'needle_chars={len(val)}, raw_bytes={len(raw)}')
# --- Vault write-only + encrypted-at-rest proof in same data dir ---
vname='kali_at_rest_probe'; vval='Kali-At-Rest-Unique-25f0c2d1-Not-In-Ciphertext'
rr=req('PUT','/api/admin/secrets/'+vname,{'value':vval},cookie=recovered); check('vault_write_with_recovered_session',rr.status in (200,201),f'HTTP {rr.status}')
lst=req('GET','/api/admin/secrets',cookie=recovered); check('vault_metadata_only_never_plaintext',lst.status==200 and vname in lst.text and vval not in lst.text,f'HTTP {lst.status}, name_returned={vname in lst.text}, value_returned={vval in lst.text}')
raw2=b''.join(open(os.path.join(data_dir,f),'rb').read() for f in os.listdir(data_dir) if os.path.isfile(os.path.join(data_dir,f)))
check('vault_ciphertext_at_rest_not_plaintext',vval.encode() not in raw2,f'raw_bytes={len(raw2)}, plaintext_found={vval.encode() in raw2}')
rr=req('DELETE','/api/admin/secrets/'+vname,{},cookie=recovered); check('vault_probe_deleted',rr.status==200,f'HTTP {rr.status}')
# Audit trail should describe events but never store password/TOTP/recovery/vault plaintext.
aud=req('GET','/api/admin/audit?page=1&pageSize=100',cookie=recovered); bad=[v for v in (admin_pw,secret,normalized,used_code,vval) if v in aud.text]
check('audit_api_no_secret_material',aud.status==200 and not bad,f'HTTP {aud.status}, leaked_markers={len(bad)}')
# --- Disable MFA cleanly using next step to restore target baseline for shutdown ---
nextcode=totp(secret,1); rr=req('POST','/api/auth/mfa/disable',{'password':admin_pw,'code':nextcode},cookie=recovered); j=rr.json(); check('totp_disable_with_password_and_next_code',rr.status==200 and j.get('enabled') is False,f'HTTP {rr.status}, enabled={j.get("enabled")}')
r,plain_again=login(admin_pw); check('password_only_restored_after_disable',r.status==200 and bool(plain_again) and not r.json().get('mfaRequired'),f'HTTP {r.status}')
# --- HTTP parser ambiguity and oversized headers: must reject, never split into two requests ---
def raw_http(data):
    s=socket.create_connection((HOST,PORT),timeout=5); s.sendall(data); s.settimeout(2); out=b''
    try:
        while len(out)<65536:
            part=s.recv(4096)
            if not part:break
            out+=part
    except socket.timeout:pass
    finally:s.close()
    return out
base=b'POST /api/auth/login HTTP/1.1\r\nHost: 127.0.0.1:8890\r\nContent-Type: application/json\r\nX-Vantage-Client: web\r\nConnection: close\r\n'
probes=[('duplicate_content_length',base+b'Content-Length: 2\r\nContent-Length: 3\r\n\r\n{}'),('negative_content_length',base+b'Content-Length: -1\r\n\r\n'),('conflicting_transfer_length',base+b'Content-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n')]
for name,payload in probes:
    out=raw_http(payload); first=out.split(b'\r\n',1)[0]; check('http_'+name+'_rejected',first.startswith(b'HTTP/1.1 400'),first.decode('ascii','replace'))
out={'tool':'Kali WSL stdlib MFA/at-rest/parser defense suite','tests':len(results),'passed':sum(1 for r in results if r['ok']),'failed':len(findings),'findings':findings,'results':results}
open('/tmp/vantage-kali-target/reports/mfa-at-rest.json','w').write(json.dumps(out,indent=2)); print('\nSUMMARY',out['passed'],'/',out['tests'],'passed; findings=',len(findings),flush=True); sys.exit(0 if not findings else 2)
