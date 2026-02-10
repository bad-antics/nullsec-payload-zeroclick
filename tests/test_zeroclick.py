import unittest,sys,os
sys.path.insert(0,os.path.join(os.path.dirname(__file__),"..","src"))
from nullsec_payload_zeroclick.core import ZeroClickAnalyzer,ZeroClickDefender

class TestZeroClick(unittest.TestCase):
    def test_surface(self):
        a=ZeroClickAnalyzer()
        r=a.analyze_surface("WiFi")
        self.assertGreater(r["count"],0)
    def test_assess_risky(self):
        a=ZeroClickAnalyzer()
        r=a.assess_device({})
        self.assertGreater(r["risk_score"],50)
    def test_assess_safe(self):
        a=ZeroClickAnalyzer()
        r=a.assess_device({"lockdown_mode":True,"auto_updates":True,"wifi_disabled_when_unused":True,"bluetooth_disabled":True,"airdrop_disabled":True})
        self.assertEqual(r["rating"],"LOW")

if __name__=="__main__": unittest.main()
