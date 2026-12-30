import json
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.error import URLError
from urllib.request import Request, urlopen

DEFAULT_WORDLIST = [
    "www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2",
    "smtp", "secure", "vpn", "admin", "portal", "api", "dev", "staging",
    "test", "app", "cdn", "static", "media", "img", "files", "download",
    "git", "gitlab", "jenkins", "ci", "docker", "registry", "monitor",
    "grafana", "prometheus", "kibana", "elastic", "db", "mysql", "postgres",
    "redis", "backup", "old", "new", "beta", "demo", "shop", "store",
    "support", "help", "docs", "wiki", "status", "mx", "mx1", "autodiscover",
    "ftp", "sso", "auth", "login", "intranet", "internal", "lab", "proxy",
]

CRT_URL = "https://crt.sh/?q=%25.{}&output=json"


def resolve_host(name, timeout=3.0):
    previous = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        infos = socket.getaddrinfo(name, None)
    except socket.gaierror:
        return []
    finally:
        socket.setdefaulttimeout(previous)
    addresses = []
    for info in infos:
        address = info[4][0]
        if address not in addresses:
            addresses.append(address)
    return addresses


def crt_sh_names(domain, timeout=20):
    url = CRT_URL.format(domain)
    request = Request(url, headers={"User-Agent": "recon-toolkit/1.0"})
    try:
        with urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8", "replace"))
    except (URLError, ValueError, OSError):
        return []
    names = set()
    for entry in payload:
        for name in str(entry.get("name_value", "")).splitlines():
            name = name.strip().lower().lstrip("*.").strip()
            if name.endswith("." + domain) or name == domain:
                names.add(name)
    return sorted(names)


def candidate_names(domain, wordlist, use_crt=True, crt_timeout=20):
    names = set()
    for word in wordlist:
        word = word.strip().lower()
        if not word:
            continue
        names.add(word + "." + domain if word != domain else domain)
    if use_crt:
        names.update(crt_sh_names(domain, timeout=crt_timeout))
    names.discard(domain)
    return sorted(names)


def enumerate_subdomains(domain, wordlist=None, workers=40, use_crt=True, timeout=3.0):
    domain = domain.strip().lower().strip(".")
    wordlist = DEFAULT_WORDLIST if wordlist is None else wordlist
    names = candidate_names(domain, wordlist, use_crt=use_crt)
    found = []
    if not names:
        return found
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(names)))) as pool:
        futures = {pool.submit(resolve_host, name, timeout): name for name in names}
        for future in as_completed(futures):
            name = futures[future]
            addresses = future.result()
            if addresses:
                found.append({"host": name, "addresses": addresses})
    found.sort(key=lambda item: item["host"])
    return found
