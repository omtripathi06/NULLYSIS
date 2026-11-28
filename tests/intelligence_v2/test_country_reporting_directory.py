import unittest

from src.intelligence_v2 import reporting


class CountryReportingDirectoryTests(unittest.TestCase):
    def test_complete_iso_roster_and_india_route_are_pinned_in_data(self):
        names = reporting.country_names()
        self.assertEqual(len(names), 249)
        self.assertEqual(names["IN"], "India")
        self.assertEqual(names["GB"], "United Kingdom")
        india = reporting.country_record("IN")
        self.assertEqual(india["cybercrime_fraud_helpline"]["value"], "1930")
        self.assertEqual(india["cybercrime_fraud_helpline"]["status"], "verified")
        self.assertEqual(india["official_reporting_email"]["value"], None)
        self.assertEqual(india["official_reporting_email"]["status"], "not_verified")

    def test_country_switching_uses_iso_and_missing_contacts_are_honest(self):
        self.assertEqual(reporting.country_record("UK")["iso2"], "GB")
        canada = reporting.find_reporting_options("CA")
        self.assertEqual(canada["country"], "Canada")
        self.assertTrue(canada["routes"][0]["verified"])
        unknown = reporting.find_reporting_options("AF")
        self.assertEqual(unknown["status"], "no_verified_national_route")
        self.assertFalse(unknown["routes"])
        self.assertIn("not guessed", unknown["message"])

    def test_first_lists_technical_teams_but_filters_private_and_handles_failure(self):
        class Response:
            def raise_for_status(self):
                pass
            def json(self):
                return {"data": [
                    {"team-full":"National Cyber Response Team", "team":"NCRT", "country":"NZ",
                     "team-type":"CSIRT", "host":"Government of Example", "website":["https://cert.example.gov"],
                     "email":"cert@example.gov", "phone":["+1-202-555-0100"]},
                    {"team-full":"Private Company CSIRT", "team":"private", "country":"NZ",
                     "host":"Example Corp", "website":["https://corp.example"]},
                    {"team-full":"Spamhaus", "team":"Spamhaus", "country":"AD",
                     "constituency-description":"Open constituency. In particular for National CERTs",
                     "website":["https://www.spamhaus.org/"]},
                ]}
        class Session:
            def get(self, url, **kwargs):
                self.url=url
                self.params=kwargs["params"]
                return Response()
        session=Session()
        found=reporting.lookup_first_incident_teams("NZ",session=session)
        self.assertEqual(len(found["teams"]),1)
        self.assertIn("not a police",found["teams"][0]["role_note"])
        self.assertEqual(session.params["country"],"NZ")

        class FailedSession:
            def get(self,*args,**kwargs):
                raise TimeoutError()
        failed=reporting.lookup_first_incident_teams("NZ",session=FailedSession())
        self.assertEqual(failed["status"],"unavailable")
        self.assertFalse(failed["teams"])


if __name__ == "__main__":
    unittest.main()
