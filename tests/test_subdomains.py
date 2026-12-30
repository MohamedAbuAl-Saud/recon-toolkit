from recon import subdomains as subdomains_module
from recon.subdomains import candidate_names, crt_sh_names, enumerate_subdomains, resolve_host


def test_candidate_names_uses_wordlist_without_crt():
    names = candidate_names("example.com", ["www", "mail"], use_crt=False)
    assert names == ["mail.example.com", "www.example.com"]


def test_candidate_names_ignores_blank_lines():
    names = candidate_names("example.com", ["", " ", "api"], use_crt=False)
    assert names == ["api.example.com"]


def test_enumerate_subdomains_filters_unresolved(monkeypatch):
    def fake_resolve(name, timeout=3.0):
        return ["93.184.216.34"] if name.startswith("www") else []

    monkeypatch.setattr(subdomains_module, "resolve_host", fake_resolve)
    found = enumerate_subdomains("example.com", wordlist=["www", "nope"], use_crt=False, workers=2)
    assert found == [{"host": "www.example.com", "addresses": ["93.184.216.34"]}]


def test_resolve_host_returns_empty_for_invalid_name():
    assert resolve_host("this-name-does-not-exist.invalid", timeout=1.0) == []


def test_crt_lookup_returns_empty_on_network_error(monkeypatch):
    def boom(request, timeout=20):
        raise OSError("no route to host")

    monkeypatch.setattr(subdomains_module, "urlopen", boom)
    assert crt_sh_names("example.com") == []
