#!/usr/bin/env python3
"""Multi-Tunnel node agent: conservative sing-box, WireGuard and OpenVPN drivers."""
import os, time, json, shutil, subprocess, hashlib, re, ipaddress, tempfile
from pathlib import Path
import requests
import psutil

MASTER=os.getenv('MULTITUNNEL_MASTER_URL','').rstrip('/')
TOKEN=os.getenv('MULTITUNNEL_API_TOKEN','')
NODE_ID=os.getenv('MULTITUNNEL_NODE_ID','')
INTERVAL=max(5,int(os.getenv('MULTITUNNEL_POLL_SECONDS','15')))
APPLY=os.getenv('MULTITUNNEL_APPLY','0')=='1'
CONFIG=Path(os.getenv('SINGBOX_CONFIG_PATH','/etc/sing-box/config.json'))
BINARY=os.getenv('SINGBOX_BINARY','/usr/bin/sing-box')
SERVICE=os.getenv('SINGBOX_SERVICE','sing-box')
UNBOUND_CONFIG=Path(os.getenv('UNBOUND_CONFIG_PATH','/etc/unbound/unbound.conf.d/multitunnel-managed.conf'))
UNBOUND_BINARY=os.getenv('UNBOUND_CHECKCONF','/usr/sbin/unbound-checkconf')
UNBOUND_SERVICE=os.getenv('UNBOUND_SERVICE','unbound')
WG_DIR=Path(os.getenv('WIREGUARD_CONFIG_DIR','/etc/wireguard'))
OVPN_DIR=Path(os.getenv('OPENVPN_CLIENT_DIR','/etc/openvpn/client'))
ALLOWED_SB={'direct','block','socks','http','shadowsocks','vless','vmess','trojan','hysteria2','tuic'}

s=requests.Session(); s.headers.update({'Authorization':'Bearer '+TOKEN,'User-Agent':'MultiTunnel-NodeAgent/1.1'})

def run(argv, timeout=30):
    return subprocess.run(argv,capture_output=True,text=True,timeout=timeout)

def safe_id(value):
    value=str(value)
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,48}',value): raise ValueError('invalid managed id')
    return 'mt-'+value

def build_singbox_outbounds(items):
    out=[]
    for item in items:
        typ=str(item.get('type','')).lower(); cfg=item.get('config')
        if typ not in ALLOWED_SB or not isinstance(cfg,dict): continue
        entry=dict(cfg); entry['type']=typ; entry['tag']=safe_id(item['id'])
        if typ in {'socks','http','shadowsocks','vless','vmess','trojan','hysteria2','tuic'}:
            if not isinstance(entry.get('server'),str) or not entry['server']: continue
            port=entry.get('server_port')
            if not isinstance(port,int) or not 1<=port<=65535: continue
        out.append(entry)
    return out

def _dns_server(server, idx, outbound_id):
    if isinstance(server,str):
        address=server; tag=f"mt-dns-{outbound_id}-{idx}"
        detour='direct'
    elif isinstance(server,dict):
        address=server.get('address') or server.get('server')
        tag=server.get('tag') or f"mt-dns-{outbound_id}-{idx}"
        detour=server.get('detour','direct')
    else: raise ValueError('DNS server must be a string or object')
    if not isinstance(address,str) or not address.strip(): raise ValueError('DNS server address is required')
    if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}',str(tag)): raise ValueError('invalid DNS tag')
    return {'tag':str(tag),'address':address.strip(),'detour':str(detour)}

def merge_singbox(existing, items):
    """Preserve all existing config; only replace this agent's tagged outbounds/DNS entries."""
    doc=dict(existing) if isinstance(existing,dict) else {}
    old_out=doc.get('outbounds',[]); old_out=old_out if isinstance(old_out,list) else []
    kept=[x for x in old_out if not (isinstance(x,dict) and str(x.get('tag','')).startswith('mt-'))]
    kept.extend(build_singbox_outbounds(items)); doc['outbounds']=kept
    dns_items=[]
    for item in items:
        if str(item.get('type','')).lower()!='dns': continue
        cfg=item.get('config') or {}; servers=cfg.get('servers')
        if not isinstance(servers,list) or not servers: raise ValueError(f"DNS Outbound {item.get('id')} requires non-empty servers")
        for i,server in enumerate(servers): dns_items.append(_dns_server(server,i,item['id']))
    if dns_items:
        dns=dict(doc.get('dns') or {})
        old_servers=dns.get('servers',[]); old_servers=old_servers if isinstance(old_servers,list) else []
        dns['servers']=[x for x in old_servers if not (isinstance(x,dict) and str(x.get('tag','')).startswith('mt-dns-'))]+dns_items
        doc['dns']=dns
        route=dict(doc.get('route') or {})
        rules=route.get('rules',[]); rules=rules if isinstance(rules,list) else []
        if not any(isinstance(x,dict) and x.get('action')=='hijack-dns' for x in rules):
            rules.insert(0,{'protocol':['dns'],'action':'hijack-dns'})
        route['rules']=rules; doc['route']=route
    return doc

def wg_config(cfg):
    iface=cfg.get('interface') if isinstance(cfg.get('interface'),dict) else cfg
    peers=cfg.get('peers')
    if not isinstance(peers,list) or not peers: raise ValueError('WireGuard requires peers[]')
    key=iface.get('private_key') or iface.get('PrivateKey')
    addresses=iface.get('address') or iface.get('addresses')
    if not key or not addresses: raise ValueError('WireGuard requires interface.private_key and address')
    lines=['[Interface]',f'PrivateKey = {key}']
    if isinstance(addresses,str): addresses=[addresses]
    for addr in addresses:
        ipaddress.ip_interface(addr); lines.append(f'Address = {addr}')
    for field,directive in [('listen_port','ListenPort'),('mtu','MTU')]:
        if iface.get(field) is not None: lines.append(f'{directive} = {int(iface[field])}')
    for peer in peers:
        if not isinstance(peer,dict) or not peer.get('public_key') or not peer.get('allowed_ips'):
            raise ValueError('Each WireGuard peer requires public_key and allowed_ips')
        lines += ['', '[Peer]', f"PublicKey = {peer['public_key']}"]
        if peer.get('preshared_key'): lines.append(f"PresharedKey = {peer['preshared_key']}")
        allowed=peer['allowed_ips'] if isinstance(peer['allowed_ips'],list) else [peer['allowed_ips']]
        for cidr in allowed: ipaddress.ip_network(cidr,strict=False); lines.append(f'AllowedIPs = {cidr}')
        if peer.get('endpoint'): lines.append(f"Endpoint = {peer['endpoint']}")
        if peer.get('persistent_keepalive') is not None: lines.append(f"PersistentKeepalive = {int(peer['persistent_keepalive'])}")
    return '\n'.join(lines)+'\n'

_DENY_OVPN={'up','down','route-up','route-pre-down','ipchange','plugin','tls-verify','learn-address','client-connect','client-disconnect','auth-user-pass-verify','script-security','daemon','writepid','log','log-append','status','management'}
def openvpn_config(cfg):
    raw=cfg.get('config_text') or cfg.get('client_config')
    if not isinstance(raw,str) or len(raw)>256_000: raise ValueError('OpenVPN requires config_text (max 256 KB)')
    remotes=0
    for line in raw.splitlines():
        x=line.strip()
        if not x or x.startswith(('#',';')) or x.startswith('<'): continue
        directive=x.split(None,1)[0].lower()
        if directive in _DENY_OVPN: raise ValueError(f'OpenVPN directive not allowed for safety: {directive}')
        if directive=='remote': remotes+=1
    if remotes<1 or not re.search(r'^\s*client\s*$',raw,re.M): raise ValueError('OpenVPN config must include client and at least one remote')
    return raw.rstrip()+'\n'

def write_private(path, content):
    path.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(prefix='.mt-',dir=str(path.parent),text=True)
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,'w',encoding='utf-8') as f: f.write(content)
        Path(tmp).replace(path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def apply_singbox(items):
    existing={}
    if CONFIG.exists():
        try: existing=json.loads(CONFIG.read_text(encoding='utf-8'))
        except Exception as e: raise RuntimeError(f'Existing sing-box config is not valid JSON; no changes made: {e}')
    doc=merge_singbox(existing,items)
    CONFIG.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(prefix='.mt-singbox-',suffix='.json',dir=str(CONFIG.parent),text=True)
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as f: json.dump(doc,f,ensure_ascii=False,indent=2)
        check=run([BINARY,'check','-c',tmp],20)
        if check.returncode: raise RuntimeError('sing-box check failed: '+(check.stderr or check.stdout)[-1200:])
        if not APPLY: return 'validated_only'
        backup=CONFIG.with_suffix(CONFIG.suffix+'.bak')
        if CONFIG.exists(): shutil.copy2(CONFIG,backup)
        Path(tmp).replace(CONFIG)
        restart=run(['/usr/bin/systemctl','restart',SERVICE],35)
        if restart.returncode:
            if backup.exists(): shutil.copy2(backup,CONFIG)
            run(['/usr/bin/systemctl','restart',SERVICE],35)
            raise RuntimeError('sing-box restart failed; previous config restored')
        return 'applied'
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def apply_wireguard(items):
    results=[]
    for item in items:
        if item.get('type')!='wireguard': continue
        name=safe_id(item['id']); path=WG_DIR/(name+'.conf'); content=wg_config(item.get('config') or {})
        WG_DIR.mkdir(parents=True,exist_ok=True)
        fd,tmp=tempfile.mkstemp(prefix='.mt-wg-',dir=str(WG_DIR),text=True)
        try:
            os.fchmod(fd,0o600)
            with os.fdopen(fd,'w',encoding='utf-8') as f: f.write(content)
            check=run(['/usr/bin/wg-quick','strip',tmp],15)
            if check.returncode: raise RuntimeError(f'WireGuard validation failed for {name}: {(check.stderr or check.stdout)[-600:]}')
            if not APPLY:
                results.append({'driver':'wireguard','id':item['id'],'status':'validated_only'})
                continue
            backup=path.with_suffix('.conf.bak')
            if path.exists(): shutil.copy2(path,backup)
            Path(tmp).replace(path)
            start=run(['/usr/bin/systemctl','enable','--now',f'wg-quick@{name}'],35)
            if start.returncode:
                if backup.exists(): shutil.copy2(backup,path)
                else: path.unlink(missing_ok=True)
                raise RuntimeError(f'WireGuard service failed for {name}; previous file restored: {(start.stderr or start.stdout)[-600:]}')
        finally:
            if os.path.exists(tmp): os.unlink(tmp)
        results.append({'driver':'wireguard','id':item['id'],'status':'applied'})
    return results

def apply_openvpn(items):
    results=[]
    for item in items:
        if item.get('type')!='openvpn': continue
        name=safe_id(item['id']); path=OVPN_DIR/(name+'.conf'); content=openvpn_config(item.get('config') or {})
        if not APPLY: results.append({'driver':'openvpn','id':item['id'],'status':'prepared_only'}); continue
        backup=path.with_suffix('.conf.bak')
        if path.exists(): shutil.copy2(path,backup)
        write_private(path,content)
        # Only the fixed OpenVPN client template is started; no user-supplied command is executed.
        start=run(['/usr/bin/systemctl','enable','--now',f'openvpn-client@{name}'],40)
        if start.returncode:
            if backup.exists(): shutil.copy2(backup,path)
            else: path.unlink(missing_ok=True)
            raise RuntimeError(f'OpenVPN service failed for {name}; previous file restored: {(start.stderr or start.stdout)[-600:]}')
        results.append({'driver':'openvpn','id':item['id'],'status':'started_config_written'})
    return results


def apply_managed_dns(profiles):
    """Render and safely apply an Unbound forwarder with explicit source-IP ACLs."""
    profiles = profiles or []
    lines = [
        "# Managed by Multi-Tunnel Node Agent. Do not edit by hand.",
        "server:",
        "    hide-identity: yes",
        "    hide-version: yes",
        "    harden-glue: yes",
        "    harden-dnssec-stripped: yes",
    ]
    for profile in profiles:
        pid = int(profile['id'])
        listen_ip = str(ipaddress.ip_address(profile['listen_ip']))
        port = int(profile['port'])
        if not 1 <= port <= 65535:
            raise ValueError(f"DNS profile {pid}: invalid port")
        upstreams = profile.get('upstreams') or []
        allowed = profile.get('allowed_cidrs') or []
        if not upstreams or not allowed:
            raise ValueError(f"DNS profile {pid}: upstreams and IP allowlist are required")
        lines.append(f"    interface: {listen_ip}@{port}")
        lines.append("    access-control: 0.0.0.0/0 refuse")
        lines.append("    access-control: ::/0 refuse")
        for cidr in allowed:
            network = ipaddress.ip_network(cidr, strict=False)
            if network.prefixlen == 0:
                raise ValueError("DNS allowlist cannot contain a public /0 network")
            lines.append(f"    access-control: {network.with_prefixlen} allow")
        lines.extend([
            "    do-not-query-localhost: no",
            "    qname-minimisation: yes",
            "",
            'forward-zone:',
            '    name: "."',
            '    forward-first: no',
        ])
        for upstream in upstreams:
            ip = str(ipaddress.ip_address(upstream))
            lines.append(f"    forward-addr: {ip}")
        lines.append("")
    content = "\n".join(lines) + "\n" if profiles else ""
    UNBOUND_CONFIG.parent.mkdir(parents=True, exist_ok=True)
    if not Path(UNBOUND_BINARY).exists():
        if APPLY:
            raise RuntimeError('unbound-checkconf is missing; install unbound before applying DNS profiles')
        return {'status': 'waiting_for_unbound', 'profiles': len(profiles)}
    temp = UNBOUND_CONFIG.with_name(UNBOUND_CONFIG.name + '.candidate')
    backup = UNBOUND_CONFIG.with_name(UNBOUND_CONFIG.name + '.bak')
    try:
        if profiles:
            write_private(temp, content)
            check_candidate = run([UNBOUND_BINARY, str(temp)], 20)
            if check_candidate.returncode:
                raise RuntimeError('Unbound candidate validation failed: ' + (check_candidate.stderr or check_candidate.stdout)[-1000:])
        if not APPLY:
            return {'status': 'validated_only', 'profiles': len(profiles)}
        had_old = UNBOUND_CONFIG.exists()
        if had_old:
            shutil.copy2(UNBOUND_CONFIG, backup)
        if profiles:
            Path(temp).replace(UNBOUND_CONFIG)
        else:
            UNBOUND_CONFIG.unlink(missing_ok=True)
        check = run([UNBOUND_BINARY], 20)
        if check.returncode:
            if had_old and backup.exists():
                shutil.copy2(backup, UNBOUND_CONFIG)
            elif not had_old:
                UNBOUND_CONFIG.unlink(missing_ok=True)
            raise RuntimeError('Unbound config validation failed; previous file restored: ' + (check.stderr or check.stdout)[-1000:])
        reload_result = run(['/usr/bin/systemctl', 'reload-or-restart', UNBOUND_SERVICE], 35)
        if reload_result.returncode:
            if had_old and backup.exists():
                shutil.copy2(backup, UNBOUND_CONFIG)
            elif not had_old:
                UNBOUND_CONFIG.unlink(missing_ok=True)
            run(['/usr/bin/systemctl', 'reload-or-restart', UNBOUND_SERVICE], 35)
            raise RuntimeError('Unbound reload failed; previous configuration restored')
        return {'status': 'applied', 'profiles': len(profiles)}
    finally:
        temp.unlink(missing_ok=True)


def apply_all(items):
    # sing-box is only touched if there are sing-box or DNS entries.
    if any(x.get('type') in ALLOWED_SB or x.get('type')=='dns' for x in items): sb=apply_singbox(items)
    else: sb='not_needed'
    wg=apply_wireguard(items); ovpn=apply_openvpn(items)
    return {'singbox':sb,'drivers':wg+ovpn}

# --- per-user inbound sync (PasarGuard-class core apply) -------------------
XRAY_CONFIG=Path(os.getenv('XRAY_CONFIG_PATH','')) if os.getenv('XRAY_CONFIG_PATH') else None
XRAY_BINARY=os.getenv('XRAY_BINARY','/usr/local/bin/xray')
XRAY_SERVICE=os.getenv('XRAY_SERVICE','xray')
CORE_ENGINE=os.getenv('MULTITUNNEL_CORE','singbox').lower()  # singbox | xray | both
XRAY_STATS_ENABLED=os.getenv('XRAY_STATS_ENABLED','0')=='1'
XRAY_STATS_SERVER=os.getenv('XRAY_STATS_SERVER','127.0.0.1:10085')

def _users_for_protocol(protocol, users):
    p=(protocol or '').upper()
    out=[]
    for u in users:
        uuid=str(u.get('uuid') or '').strip()
        password=str(u.get('password') or '').strip()
        name=str(u.get('username') or u.get('sub_id') or 'user')[:64]
        if p in ('VLESS','VMESS','TUIC'):
            if not uuid: continue
            entry={'name':name,'email':str(u.get('sub_id') or name),'uuid':uuid}
            if password: entry['password']=password
            out.append(entry)
        elif p in ('TROJAN','HYSTERIA2','SHADOWSOCKS'):
            if not password: continue
            entry={'name':name,'email':str(u.get('sub_id') or name),'password':password}
            if uuid: entry['uuid']=uuid
            out.append(entry)
    return out

def build_managed_inbounds(inbounds, users):
    """Build sing-box inbound objects tagged mt-in-* with current user list."""
    result=[]
    for ib in inbounds or []:
        proto=(ib.get('protocol') or '').upper()
        tag=ib.get('tag') or f"mt-in-{ib.get('id')}"
        port=int(ib.get('port') or 0)
        cfg=ib.get('config') if isinstance(ib.get('config'),dict) else {}
        if not port or proto not in {'VLESS','VMESS','TROJAN','SHADOWSOCKS','HYSTERIA2','TUIC'}:
            continue
        users_list=_users_for_protocol(proto, users)
        if proto=='VLESS':
            entry={
                'type':'vless','tag':tag,'listen':'::','listen_port':port,
                'users':[{'name':u['name'],'uuid':u['uuid']} for u in users_list],
            }
            security=(cfg.get('security') or '').lower()
            if security in ('tls','reality'):
                tls={'enabled':True,'server_name':cfg.get('sni') or 'www.cloudflare.com'}
                if security=='reality':
                    tls['reality']={
                        'enabled':True,
                        'handshake':{'server':cfg.get('sni') or 'www.cloudflare.com','server_port':443},
                        'private_key':cfg.get('private_key') or cfg.get('privkey') or '',
                        'short_id':[cfg.get('sid')] if cfg.get('sid') else [''],
                    }
                entry['tls']=tls
            result.append(entry)
        elif proto=='VMESS':
            result.append({
                'type':'vmess','tag':tag,'listen':'::','listen_port':port,
                'users':[{'name':u['name'],'uuid':u['uuid'],'alterId':0} for u in users_list],
            })
        elif proto=='TROJAN':
            entry={
                'type':'trojan','tag':tag,'listen':'::','listen_port':port,
                'users':[{'name':u['name'],'password':u['password']} for u in users_list],
            }
            if cfg.get('sni'):
                entry['tls']={'enabled':True,'server_name':cfg.get('sni')}
            result.append(entry)
        elif proto=='SHADOWSOCKS':
            method=cfg.get('method') or 'chacha20-ietf-poly1305'
            if users_list:
                result.append({
                    'type':'shadowsocks','tag':tag,'listen':'::','listen_port':port,
                    'method':method,'password':users_list[0]['password'],
                    'users':[{'name':u['name'],'password':u['password']} for u in users_list],
                })
        elif proto=='HYSTERIA2':
            result.append({
                'type':'hysteria2','tag':tag,'listen':'::','listen_port':port,
                'users':[{'name':u['name'],'password':u['password']} for u in users_list],
                'tls':{'enabled':True,'server_name':cfg.get('sni') or 'www.cloudflare.com'},
            })
        elif proto=='TUIC':
            result.append({
                'type':'tuic','tag':tag,'listen':'::','listen_port':port,
                'users':[{'name':u['name'],'uuid':u['uuid'],'password':u.get('password','')} for u in users_list],
                'congestion_control':cfg.get('congestion_control') or 'bbr',
                'tls':{'enabled':True,'server_name':cfg.get('sni') or 'www.cloudflare.com'},
            })
    return result

def merge_singbox_users(existing, inbounds, users):
    """Replace only managed mt-in-* inbounds; keep everything else intact."""
    doc=json.loads(json.dumps(existing)) if existing else {}
    old=doc.get('inbounds') if isinstance(doc.get('inbounds'),list) else []
    kept=[x for x in old if not (isinstance(x,dict) and str(x.get('tag','')).startswith('mt-in-'))]
    managed=build_managed_inbounds(inbounds, users)
    doc['inbounds']=kept+managed
    return doc, len(managed), len(users)

def write_checked_singbox(doc):
    CONFIG.parent.mkdir(parents=True, exist_ok=True)
    fd,tmp=tempfile.mkstemp(prefix='.mt-singbox-',suffix='.json',dir=str(CONFIG.parent),text=True)
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as f: json.dump(doc,f,ensure_ascii=False,indent=2)
        check=run([BINARY,'check','-c',tmp],20)
        if check.returncode: raise RuntimeError('sing-box check failed: '+(check.stderr or check.stdout)[-1200:])
        if not APPLY:
            return 'validated_only'
        backup=CONFIG.with_suffix(CONFIG.suffix+'.bak')
        if CONFIG.exists(): shutil.copy2(CONFIG,backup)
        Path(tmp).replace(CONFIG)
        restart=run(['/usr/bin/systemctl','restart',SERVICE],35)
        if restart.returncode:
            if backup.exists(): shutil.copy2(backup,CONFIG)
            run(['/usr/bin/systemctl','restart',SERVICE],35)
            raise RuntimeError('sing-box restart failed; previous config restored')
        return 'applied'
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def apply_singbox_users(inbounds, users):
    existing={}
    if CONFIG.exists():
        try: existing=json.loads(CONFIG.read_text(encoding='utf-8'))
        except Exception as e: raise RuntimeError(f'Existing sing-box config is not valid JSON: {e}')
    doc, n_in, n_users=merge_singbox_users(existing, inbounds, users)
    status=write_checked_singbox(doc)
    return {'status':status,'managed_inbounds':n_in,'users':n_users}

def merge_xray_users(existing, inbounds, users):
    """Replace clients on managed inbounds (tag mt-* or matching panel port)."""
    doc=json.loads(json.dumps(existing)) if existing else {}
    ibs=doc.get('inbounds') if isinstance(doc.get('inbounds'),list) else []
    by_port={}
    for ib in inbounds or []:
        by_port[int(ib.get('port') or 0)]=ib
    for inbound in ibs:
        if not isinstance(inbound,dict): continue
        port=int(inbound.get('port') or 0)
        settings=inbound.get('settings') if isinstance(inbound.get('settings'),dict) else {}
        protocol=(inbound.get('protocol') or '').lower()
        tag=str(inbound.get('tag') or '')
        managed=tag.startswith('mt-') or port in by_port
        if not managed: continue
        panel=by_port.get(port) or {}
        ulist=_users_for_protocol(panel.get('protocol') or protocol, users)
        if protocol in ('vless','vmess'):
            settings['clients']=[{'id':u['uuid'],'email':u.get('email',u['name']),'level':0} for u in ulist]
            inbound['settings']=settings
        elif protocol=='trojan':
            settings['clients']=[{'password':u['password'],'email':u['name']} for u in ulist]
            inbound['settings']=settings
        elif protocol=='shadowsocks':
            if ulist:
                settings['password']=ulist[0]['password']
                inbound['settings']=settings
    doc['inbounds']=ibs
    return doc

def apply_xray_users(inbounds, users):
    if not XRAY_CONFIG: return {'status':'skipped','reason':'XRAY_CONFIG_PATH not set'}
    existing={}
    if XRAY_CONFIG.exists():
        try: existing=json.loads(XRAY_CONFIG.read_text(encoding='utf-8'))
        except Exception as e: raise RuntimeError(f'Existing xray config invalid JSON: {e}')
    doc=merge_xray_users(existing, inbounds, users)
    XRAY_CONFIG.parent.mkdir(parents=True, exist_ok=True)
    fd,tmp=tempfile.mkstemp(prefix='.mt-xray-',suffix='.json',dir=str(XRAY_CONFIG.parent),text=True)
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as f: json.dump(doc,f,ensure_ascii=False,indent=2)
        if Path(XRAY_BINARY).exists():
            check=run([XRAY_BINARY,'run','-test','-c',tmp],20)
            if check.returncode: raise RuntimeError('xray test failed: '+(check.stderr or check.stdout)[-1200:])
        if not APPLY:
            return {'status':'validated_only','users':len(users)}
        backup=XRAY_CONFIG.with_suffix(XRAY_CONFIG.suffix+'.bak')
        if XRAY_CONFIG.exists(): shutil.copy2(XRAY_CONFIG,backup)
        Path(tmp).replace(XRAY_CONFIG)
        restart=run(['/usr/bin/systemctl','restart',XRAY_SERVICE],35)
        if restart.returncode:
            if backup.exists(): shutil.copy2(backup,XRAY_CONFIG)
            run(['/usr/bin/systemctl','restart',XRAY_SERVICE],35)
            raise RuntimeError('xray restart failed; previous config restored')
        return {'status':'applied','users':len(users)}
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def apply_users(inbounds, users):
    result={}
    if CORE_ENGINE in ('singbox','both','sing-box'):
        result['singbox']=apply_singbox_users(inbounds, users)
    if CORE_ENGINE in ('xray','both') or XRAY_CONFIG:
        result['xray']=apply_xray_users(inbounds, users)
    if not result:
        result['singbox']=apply_singbox_users(inbounds, users)
    return result

def collect_xray_user_counters():
    """Read cumulative per-user counters from an enabled Xray Stats API."""
    if not XRAY_STATS_ENABLED or not Path(XRAY_BINARY).exists():
        return []
    try:
        result=run([XRAY_BINARY,'api','statsquery',f'--server={XRAY_STATS_SERVER}','-pattern','user>>>'],12)
        if result.returncode:
            return []
        payload=json.loads(result.stdout or '{}')
        totals={}
        for item in payload.get('stat',[]):
            name=str(item.get('name',''))
            match=re.match(r'^user>>>(.+?)>>>traffic>>>(uplink|downlink)
    """Return real host utilization percentages for the Master heartbeat."""
    vm = psutil.virtual_memory()
    disk_path = '/'
    du = psutil.disk_usage(disk_path)
    return {
        'cpu_percent': float(psutil.cpu_percent(interval=0.2)),
        'memory_percent': float(vm.percent),
        'disk_percent': float(du.percent),
    }

def main():
    if not MASTER or not TOKEN or not NODE_ID:
        raise SystemExit('Set MULTITUNNEL_MASTER_URL, MULTITUNNEL_API_TOKEN and MULTITUNNEL_NODE_ID')
    last_out=''
    last_users=''
    last_dns=''
    while True:
        try:
            try:
                r=s.get(f'{MASTER}/api/nodes/{NODE_ID}/desired-state',timeout=15)
                r.raise_for_status()
                payload=r.json()
                items=payload.get('outbounds',[])
                users=payload.get('users',[])
                inbounds=payload.get('inbounds',[])
                dns_profiles=payload.get('dns_profiles',[])
            except Exception:
                r=s.get(f'{MASTER}/api/nodes/{NODE_ID}/desired-outbounds',timeout=12)
                r.raise_for_status()
                payload=r.json()
                items=payload.get('outbounds',[])
                ur=s.get(f'{MASTER}/api/nodes/{NODE_ID}/desired-users',timeout=12)
                ur.raise_for_status()
                up=ur.json()
                users=up.get('users',[])
                inbounds=up.get('inbounds',[])
                dns_profiles=payload.get('dns_profiles',[])

            dig_out=hashlib.sha256(json.dumps(items,sort_keys=True).encode()).hexdigest()
            dig_users=hashlib.sha256(json.dumps({'u':users,'i':inbounds},sort_keys=True).encode()).hexdigest()
            dig_dns=hashlib.sha256(json.dumps(dns_profiles,sort_keys=True).encode()).hexdigest()
            result={}
            if dig_out!=last_out:
                result['outbounds']=apply_all(items)
                last_out=dig_out
            if dig_users!=last_users:
                result['users']=apply_users(inbounds, users)
                last_users=dig_users
            if dig_dns!=last_dns:
                result['dns']=apply_managed_dns(dns_profiles)
                last_dns=dig_dns
            if result:
                print(json.dumps({'status':'synced','result':result,'user_count':len(users)},ensure_ascii=False),flush=True)
            try:
                s.post(f'{MASTER}/api/nodes/heartbeat',json={'node_id':NODE_ID,**collect_metrics()},timeout=8)
            except Exception:
                pass
            if XRAY_STATS_ENABLED:
                counters=collect_xray_user_counters()
                if counters:
                    try: s.post(f'{MASTER}/api/nodes/traffic',json={'node_id':NODE_ID,'users':counters},timeout=10)
                    except Exception as exc: print('traffic report warning:',str(exc)[:250],flush=True)
        except Exception as e:
            print('sync error:',str(e)[:700],flush=True)
        time.sleep(INTERVAL)

if __name__=='__main__':
    main()
,name)
            if not match:
                continue
            sub_id,direction=match.groups()
            try: value=max(0,int(item.get('value',0)))
            except (TypeError,ValueError): continue
            totals.setdefault(sub_id,{'sub_id':sub_id,'uplink_bytes':0,'downlink_bytes':0})
            totals[sub_id]['uplink_bytes' if direction=='uplink' else 'downlink_bytes'] += value
        return list(totals.values())
    except Exception as exc:
        print('xray stats warning:',str(exc)[:300],flush=True)
        return []

def collect_metrics():
    """Return real host utilization percentages for the Master heartbeat."""
    vm = psutil.virtual_memory()
    disk_path = '/'
    du = psutil.disk_usage(disk_path)
    return {
        'cpu_percent': float(psutil.cpu_percent(interval=0.2)),
        'memory_percent': float(vm.percent),
        'disk_percent': float(du.percent),
    }

def main():
    if not MASTER or not TOKEN or not NODE_ID:
        raise SystemExit('Set MULTITUNNEL_MASTER_URL, MULTITUNNEL_API_TOKEN and MULTITUNNEL_NODE_ID')
    last_out=''
    last_users=''
    last_dns=''
    while True:
        try:
            try:
                r=s.get(f'{MASTER}/api/nodes/{NODE_ID}/desired-state',timeout=15)
                r.raise_for_status()
                payload=r.json()
                items=payload.get('outbounds',[])
                users=payload.get('users',[])
                inbounds=payload.get('inbounds',[])
                dns_profiles=payload.get('dns_profiles',[])
            except Exception:
                r=s.get(f'{MASTER}/api/nodes/{NODE_ID}/desired-outbounds',timeout=12)
                r.raise_for_status()
                payload=r.json()
                items=payload.get('outbounds',[])
                ur=s.get(f'{MASTER}/api/nodes/{NODE_ID}/desired-users',timeout=12)
                ur.raise_for_status()
                up=ur.json()
                users=up.get('users',[])
                inbounds=up.get('inbounds',[])
                dns_profiles=payload.get('dns_profiles',[])

            dig_out=hashlib.sha256(json.dumps(items,sort_keys=True).encode()).hexdigest()
            dig_users=hashlib.sha256(json.dumps({'u':users,'i':inbounds},sort_keys=True).encode()).hexdigest()
            dig_dns=hashlib.sha256(json.dumps(dns_profiles,sort_keys=True).encode()).hexdigest()
            result={}
            if dig_out!=last_out:
                result['outbounds']=apply_all(items)
                last_out=dig_out
            if dig_users!=last_users:
                result['users']=apply_users(inbounds, users)
                last_users=dig_users
            if dig_dns!=last_dns:
                result['dns']=apply_managed_dns(dns_profiles)
                last_dns=dig_dns
            if result:
                print(json.dumps({'status':'synced','result':result,'user_count':len(users)},ensure_ascii=False),flush=True)
            try:
                s.post(f'{MASTER}/api/nodes/heartbeat',json={'node_id':NODE_ID,**collect_metrics()},timeout=8)
            except Exception:
                pass
        except Exception as e:
            print('sync error:',str(e)[:700],flush=True)
        time.sleep(INTERVAL)

if __name__=='__main__':
    main()
