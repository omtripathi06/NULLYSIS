import unittest
from src.intelligence_v2.pipeline import analyze

class PipelineTests(unittest.TestCase):
    def test_all_seven_layers_exist(self):
        r=analyze("Please share OTP immediately",enable_network=False)
        self.assertEqual(set(r.layers),{f"L{i}" for i in range(1,8)})
    def test_extracts_url_email_upi(self):
        r=analyze("Visit https://example.org and email a@b.com or pay test@upi",enable_network=False)
        self.assertIn("https://example.org",r.indicators["urls"])
        self.assertIn("a@b.com",r.indicators["emails"])
        self.assertIn("test@upi",r.indicators["upis"])
    def test_unknown_not_auto_fraud(self):
        r=analyze("Hello from Zorblax community group",enable_network=False)
        self.assertNotEqual(r.risk["verdict"],"FRAUD / HIGH RISK INDICATORS")
    def test_action_aware_response(self):
        r=analyze("Your account",user_actions=["shared_otp"],enable_network=False)
        self.assertTrue(any("bank" in x.lower() for x in r.response["recommended_steps"]))
if __name__=="__main__": unittest.main()
