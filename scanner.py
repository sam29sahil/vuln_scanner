import nmap, requests, socket

nm = nmap.PortScanner()

def port_scan(target, ports_range, timing="-T4"):
    try:
        nm.scan(hosts=target, arguments=f"-p {ports_range} {timing}")
        results=[]
        for host in nm.all_hosts():
            for proto in nm[host].all_protocols():
                for port,data in nm[host][proto].items():
                    results.append({"port": port, "state": data.get("state"), "service": data.get("name")})
        return results
    except Exception as e:
        return {"error":str(e)}

def check_http_headers(target):
    try:
        url = target if target.startswith("http") else f"http://{target}"
        r = requests.get(url, timeout=5)
        return dict(r.headers)
    except Exception as e:
        return {"error":str(e)}

def geoip_lookup(target):
    try:
        ip = socket.gethostbyname(target)
        r = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
        return r.json()
    except Exception as e:
        return {"error":str(e)}

