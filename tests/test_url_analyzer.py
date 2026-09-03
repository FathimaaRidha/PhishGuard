import sys
sys.path.insert(0,'backend')
from app.analyzers.url_analyzer import analyze_url

def test_ip_url_is_risky():
    r=analyze_url('http://192.168.1.10/login/verify/account')
    assert r['risk']['score'] >= 25

def test_normal_url_has_low_score():
    r=analyze_url('https://example.com')
    assert r['risk']['score'] <= 20
