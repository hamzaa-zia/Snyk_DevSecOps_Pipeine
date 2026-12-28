import unittest

from app import app


class HealthEndpointTest(unittest.TestCase):
    def test_health_returns_ok(self):
        response = app.test_client().get("/health")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"status": "ok"})

    def test_scanner_fixtures_are_not_mounted(self):
        routes = {rule.rule for rule in app.url_map.iter_rules()}

        self.assertNotIn("/search", routes)


if __name__ == "__main__":
    unittest.main()
