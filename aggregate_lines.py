import urllib.request, json, base64, socket, concurrent.futures, time
from urllib.parse import unquote, parse_qs, urlparse

UA={"User-Agent":"sing-box"}
def fetch(u):
    req=urllib.request.Request(u,headers=UA)
    return urllib.request.urlopen(req,timeout=25).read().decode("utf-8","ignore")

def b64(s):
    s=s.strip().replace("-","+").replace("_","/")
    s+="="*(-len(s)%4)
    return base64.b64decode(s).decode("utf-8","ignore")

nodes=[]
# 1) sing-box json source
try:
    j=json.loads(fetch("https://leidahub.top/sing-box.json"))
    skip={"selector","urltest","direct","block","dns"}
    for o in j.get("outbounds",[]):
        if o.get("type") not in skip and o.get("server"):
            nodes.append(o)
    print("leidahub sing-box",len(nodes))
except Exception as e: print("leidahub ERR",e)

# 2) v2ray txt sources, parse common links
def parse_link(link):
    try:
        scheme=link.split("://")[0].lower(); rest=link.split("://",1)[1]
        name=unquote(rest.split("#",1)[1]) if "#" in rest else scheme
        main=rest.split("#")[0].split("?")[0]
        q={k:v[0] for k,v in parse_qs(rest.split("?",1)[1].split("#")[0]).items()} if "?" in rest else {}
        def hp(s):
            s=s.rsplit("@",1)[-1]
            return s.rsplit(":",1)[0].strip("[]"), int(s.rsplit(":",1)[1])
        def tls(host,force=False):
            sec=q.get("security")
            if not force and sec not in ("tls","reality"): return None
            t={"enabled":True,"server_name":q.get("sni") or q.get("servername") or q.get("peer") or host}
            if q.get("insecure")=="1" or q.get("allowInsecure")=="1": t["insecure"]=True
            fp=q.get("fp") or q.get("fingerprint")
            if fp or sec=="reality":
                ok={"chrome","firefox","edge","safari","360","qq","ios","android","random","randomized"}
                t["utls"]={"enabled":True,"fingerprint":fp if fp in ok else "chrome"}
            if sec=="reality":
                t["reality"]={"enabled":True,"public_key":q.get("pbk",""),"short_id":q.get("sid","")}
            return t
        def transport(o):
            ty=q.get("type") or q.get("net")
            if ty=="ws": o["transport"]={"type":"ws","path":q.get("path","/"),"headers":{"Host":q.get("host") or q.get("sni") or ""}}
            elif ty=="grpc": o["transport"]={"type":"grpc","service_name":q.get("serviceName") or q.get("path") or ""}
            elif ty=="httpupgrade": o["transport"]={"type":"httpupgrade","path":q.get("path","/"),"host":q.get("host","")}
        if scheme=="ss":
            dec=main if "@" in main else b64(main)
            host,port=hp(dec); cred=dec.rsplit("@",1)[0]
            mp=cred if ":" in cred else b64(cred)
            return {"type":"shadowsocks","tag":name,"server":host,"server_port":port,"method":mp.split(":")[0],"password":mp.split(":",1)[1]}
        if scheme in ("trojan","vless"):
            host,port=hp(main); cred=unquote(main.rsplit("@",1)[0])
            o={"type":scheme,"tag":name,"server":host,"server_port":port}
            o["password" if scheme=="trojan" else "uuid"]=cred
            t=tls(host,scheme=="trojan")
            if t: o["tls"]=t
            if q.get("flow"): o["flow"]=q["flow"]
            transport(o); return o
        if scheme in ("hysteria2","hy2"):
            host,port=hp(main)
            o={"type":"hysteria2","tag":name,"server":host,"server_port":port,"password":main.rsplit("@",1)[0]}
            t=tls(host,True)
            if t: o["tls"]=t
            if q.get("obfs"): o["obfs"]={"type":q["obfs"],"password":q.get("obfs-password","")}
            return o
        if scheme=="tuic":
            host,port=hp(main); cred=main.rsplit("@",1)[0]
            o={"type":"tuic","tag":name,"server":host,"server_port":port,"uuid":cred.split(":")[0],
               "password":cred.split(":",1)[1] if ":" in cred else "","congestion_control":"bbr","udp_relay_mode":"native"}
            t=tls(host,True) or {"enabled":True}; t.setdefault("alpn",["h3"]); o["tls"]=t; return o
        if scheme=="anytls":
            host,port=hp(main)
            o={"type":"anytls","tag":name,"server":host,"server_port":port,"password":main.rsplit("@",1)[0]}
            t=tls(host,True)
            if t: o["tls"]=t
            return o
        if scheme=="vmess":
            jj=json.loads(b64(main)); host=jj["add"]
            o={"type":"vmess","tag":jj.get("ps",name),"server":host,"server_port":int(jj["port"]),
               "uuid":jj["id"],"security":jj.get("scy") or "auto","alter_id":int(jj.get("aid") or 0)}
            if jj.get("tls")=="tls":
                o["tls"]={"enabled":True,"server_name":jj.get("sni") or host}
            net=jj.get("net")
            if net=="ws": o["transport"]={"type":"ws","path":jj.get("path","/"),"headers":{"Host":jj.get("host","")}}
            elif net=="grpc": o["transport"]={"type":"grpc","service_name":jj.get("path","")}
            return o
    except Exception:
        return None
    return None

for name,url in [
 ("ripaojiedian","https://raw.githubusercontent.com/ripaojiedian/freenode/main/sub"),
 ("ermaozi","https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt"),
 ("free-nodes","https://raw.githubusercontent.com/free-nodes/v2rayfree/main/sub"),
 ("peasoft","https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt"),
]:
    try:
        text=fetch(url).strip()
        try:
            dec=b64("".join(text.split()))
            if "://" in dec: text=dec
        except Exception: pass
        got=[parse_link(l.strip()) for l in text.splitlines() if "://" in l]
        got=[g for g in got if g]
        print(name,len(got)); nodes+=got
    except Exception as e: print(name,"ERR",e)

# dedupe
seen=set(); uniq=[]
for n in nodes:
    cred=str(n.get("password",""))+str(n.get("uuid",""))+str(n.get("auth_str",""))
    key=(n.get("type"),n.get("server"),n.get("server_port"),hash(cred))
    if key in seen: continue
    seen.add(key); uniq.append(n)
print("deduped",len(uniq))

# deep_lines filters: loopback/private fake nodes, weak SS ciphers
import ipaddress, sys
def bad(n):
    srv=str(n.get("server",""))
    try:
        ip=ipaddress.ip_address(srv)
        if ip.is_loopback or ip.is_private or ip.is_unspecified: return True
    except Exception:
        if srv in ("localhost",) or srv.endswith(".local"): return True
    if n.get("type")=="shadowsocks" and str(n.get("method","")).lower() in (
        "rc4-md5","aes-128-cfb","aes-192-cfb","aes-256-cfb","aes-128-ctr","aes-256-ctr"):
        return True
    return False
before=len(uniq); uniq=[n for n in uniq if not bad(n)]
print("filtered",before-len(uniq),"left",len(uniq))

REGION_KEYS=[("日本",["日本","JP","Japan"]),("新加坡",["新加坡","SG","Singapore"]),
 ("香港",["香港","HK","Hong Kong"]),("台湾",["台湾","TW","Taiwan"]),
 ("韩国",["韩国","KR","Korea"]),("美国",["美国","US","United States"]),
 ("德国",["德国","DE","Germany"]),("荷兰",["荷兰","NL","Netherlands"]),
 ("英国",["英国","GB","UK","United Kingdom"]),("法国",["法国","FR","France"])]
def region(n):
    tag=str(n.get("tag",""))
    for name,keys in REGION_KEYS:
        if any(k in tag for k in keys): return name
    return "未知"
def proto_score(n):
    t=n.get("type"); tls=n.get("tls") or {}
    if t=="vless" and (tls.get("reality") or {}).get("enabled"): return 50
    if t=="vless" and tls.get("enabled"): return 45
    if t=="trojan": return 40
    if t in ("hysteria2","tuic","anytls"): return 35
    if t=="shadowsocks": return 25
    if t=="vmess": return 15
    return 10
def region_score(r):
    return {"日本":30,"新加坡":28,"香港":28,"台湾":26,"韩国":24,
            "美国":15,"荷兰":12,"英国":12,"法国":12,"德国":5}.get(r,8)
for n in uniq:
    n["_region"]=region(n)
    n["_score"]=proto_score(n)+region_score(n["_region"])

udp={"hysteria2","hysteria","tuic"}
probe_mode="--probe" in sys.argv
lat={}
if probe_mode:
    # Only meaningful on a real network (GitHub Actions runner).
    # This VM's egress proxy fake-accepts TCP, so local probe
    # results are worthless (deep_lines) and never claimed.
    def probe(n):
        t=time.time()
        try:
            with socket.create_connection((n["server"],int(n["server_port"])),timeout=2.0):
                return id(n),int((time.time()-t)*1000)
        except Exception:
            return id(n),-1
    tcp=[n for n in uniq if n.get("type") not in udp]
    with concurrent.futures.ThreadPoolExecutor(96) as ex:
        lat=dict(ex.map(probe,tcp))
    alive=[n for n in tcp if lat.get(id(n),-1)>=0]
    print("probe alive",len(alive),"/",len(tcp))
    uniq=alive+[n for n in uniq if n.get("type") in udp]
    for n in uniq:
        ms=lat.get(id(n),-1); n["_latency_ms"]=ms
        if ms>=0: n["_score"]+=max(0,30-ms//20)
else:
    for n in uniq: n["_latency_ms"]=-1

uniq.sort(key=lambda n:-n["_score"])
# quotas: Germany cap 20% of 180, SS cap half, UDP 30
out=[]; counts={"德国":0,"shadowsocks":0,"udp":0}
for n in uniq:
    if len(out)>=180: break
    if n.get("type") in udp and counts["udp"]>=30: continue
    if n["_region"]=="德国" and counts["德国"]>=36: continue
    if n.get("type")=="shadowsocks" and counts["shadowsocks"]>=90: continue
    out.append(n)
    if n["_region"]=="德国": counts["德国"]+=1
    if n.get("type")=="shadowsocks": counts["shadowsocks"]+=1
    if n.get("type") in udp: counts["udp"]+=1
tagc={}
for n in out:
    tag=n.get("tag") or n.get("type")
    tagc[tag]=tagc.get(tag,0)+1
    if tagc[tag]>1: n["tag"]=f"{tag} #{tagc[tag]}"
doc={"version":1,"outbounds":out,"updated_at":int(time.time()),"count":len(out),
     "verified":"github-actions-tcp" if probe_mode else "none-local-aggregate",
     "note":"free public nodes; app re-probes locally and failovers until exit verified"}
open("/home/hatch/workspace/vpn_study_20261219/lines/lines.json","w").write(json.dumps(doc,ensure_ascii=False))
meta={"updated_at":doc["updated_at"],"count":len(out),"verified":doc["verified"]}
open("/home/hatch/workspace/vpn_study_20261219/lines/lines.meta.json","w").write(json.dumps(meta,ensure_ascii=False,indent=1))
from collections import Counter
print("lines",len(out),Counter(n["_region"] for n in out),Counter(n.get("type") for n in out))
