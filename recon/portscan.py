import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

SERVICE_MAP = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    587: "smtp-submission",
    631: "ipp",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1521: "oracle",
    2049: "nfs",
    2375: "docker",
    2376: "docker-tls",
    3000: "http-dev",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5672: "amqp",
    5900: "vnc",
    6379: "redis",
    8080: "http-proxy",
    8443: "https-alt",
    9200: "elasticsearch",
    11211: "memcached",
    27017: "mongodb",
}

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587,
    993, 995, 1433, 1521, 2049, 2375, 3000, 3306, 3389, 5432, 5900, 6379,
    8080, 8443, 9200, 27017,
]

HTTP_PORTS = {80, 3000, 443, 8080, 8443, 9200}


def parse_ports(spec):
    ports = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start_text, end_text = chunk.split("-", 1)
            start, end = int(start_text), int(end_text)
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            ports.add(int(chunk))
    valid = sorted(port for port in ports if 0 < port < 65536)
    if not valid:
        raise ValueError("no valid ports in specification")
    return valid


def grab_banner(sock, port, service):
    if port in HTTP_PORTS or service.startswith("http"):
        try:
            sock.sendall(b"GET / HTTP/1.0\r\nHost: recon\r\nUser-Agent: recon-toolkit/1.0\r\n\r\n")
        except OSError:
            return ""
    sock.settimeout(1.5)
    try:
        data = sock.recv(1024)
    except (socket.timeout, OSError):
        return ""
    text = data.decode("utf-8", "replace")
    for line in text.splitlines():
        line = line.strip()
        if line:
            return line[:180]
    return ""


def scan_port(host, port, timeout=1.0, banner=True):
    service = SERVICE_MAP.get(port, "unknown")
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return None
    family, socktype, proto, _, address = infos[0]
    sock = socket.socket(family, socktype, proto)
    sock.settimeout(timeout)
    started = time.perf_counter()
    code = sock.connect_ex(address)
    elapsed = round((time.perf_counter() - started) * 1000, 2)
    if code != 0:
        sock.close()
        return None
    result = {
        "port": port,
        "state": "open",
        "service": service,
        "response_ms": elapsed,
        "banner": "",
    }
    if banner:
        result["banner"] = grab_banner(sock, port, service)
    sock.close()
    return result


def scan_host(host, ports, timeout=1.0, workers=100, banner=True):
    results = []
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(ports)))) as pool:
        futures = [pool.submit(scan_port, host, port, timeout, banner) for port in ports]
        for future in as_completed(futures):
            item = future.result()
            if item is not None:
                results.append(item)
    results.sort(key=lambda item: item["port"])
    return results
