import os
import sqlite3
import tempfile
import unittest

from app import create_app


PASSWORD = "a-long-local-test-passphrase"


class CommerceApiTest(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = os.path.join(self.temp_dir.name, "commerce.sqlite3")
        self.app = create_app({"TESTING": True, "DATABASE": self.database})
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    def register(self, email="buyer@example.test"):
        return self.client.post(
            "/api/auth/register",
            json={"name": "Test Buyer", "email": email, "password": PASSWORD},
        )

    def login(self, email="buyer@example.test"):
        response = self.client.post(
            "/api/auth/login", json={"email": email, "password": PASSWORD}
        )
        return response, {"Authorization": f"Bearer {response.json['access_token']}"}

    def test_registration_login_cart_checkout_and_persisted_order(self):
        registration = self.register()
        self.assertEqual(registration.status_code, 201)
        self.assertEqual(self.register().status_code, 409)

        with sqlite3.connect(self.database) as db:
            password_hash = db.execute("SELECT password_hash FROM users").fetchone()[0]
        self.assertNotEqual(password_hash, PASSWORD)

        login, headers = self.login()
        self.assertEqual(login.status_code, 200)
        token = login.json["access_token"]
        with sqlite3.connect(self.database) as db:
            stored_token = db.execute("SELECT token_hash FROM auth_tokens").fetchone()[0]
        self.assertNotEqual(stored_token, token)

        products = self.client.get("/api/products")
        self.assertEqual(products.status_code, 200)
        self.assertTrue(products.json["products"])

        cart = self.client.put(
            "/api/cart/items/tee-001", json={"quantity": 2}, headers=headers
        )
        self.assertEqual(cart.status_code, 200)
        self.assertEqual(cart.json["total_cents"], 4800)

        checkout = self.client.post("/api/checkout", headers=headers)
        self.assertEqual(checkout.status_code, 201)
        order = checkout.json["order"]
        self.assertEqual(order["status"], "confirmed")
        self.assertEqual(order["payment_status"], "simulated_paid")
        self.assertEqual(order["items"][0]["name"], "Everyday T-shirt")
        self.assertEqual(order["total_cents"], 4800)
        self.assertEqual(self.client.get("/api/cart", headers=headers).json["items"], [])
        self.assertEqual(len(self.client.get("/api/orders", headers=headers).json["orders"]), 1)

        self.app = create_app({"TESTING": True, "DATABASE": self.database})
        self.client = self.app.test_client()
        self.assertEqual(self.client.get("/api/orders", headers=headers).status_code, 200)

    def test_rejects_bad_quantities_empty_checkout_and_insufficient_stock(self):
        self.register()
        _, headers = self.login()
        self.assertEqual(self.client.post("/api/checkout", headers=headers).status_code, 409)

        for quantity in (0, -1, 1.5, True, "2"):
            response = self.client.put(
                "/api/cart/items/tee-001",
                json={"quantity": quantity},
                headers=headers,
            )
            self.assertEqual(response.status_code, 400)
            self.assertEqual(response.json["error"]["code"], "invalid_quantity")

        response = self.client.put(
            "/api/cart/items/tee-001", json={"quantity": 21}, headers=headers
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json["error"]["code"], "out_of_stock")

    def test_cart_and_orders_are_scoped_to_the_authenticated_user(self):
        self.register()
        _, first_headers = self.login()
        self.client.put(
            "/api/cart/items/mug-001", json={"quantity": 1}, headers=first_headers
        )
        self.register("second@example.test")
        _, second_headers = self.login("second@example.test")
        self.assertEqual(self.client.get("/api/cart", headers=second_headers).json["items"], [])

        order = self.client.post("/api/checkout", headers=first_headers).json["order"]
        hidden_order = self.client.get(
            f"/api/orders/{order['id']}", headers=second_headers
        )
        self.assertEqual(hidden_order.status_code, 404)

    def test_declined_simulated_payment_keeps_cart_and_creates_no_order(self):
        self.register()
        _, headers = self.login()
        self.client.put(
            "/api/cart/items/mug-001", json={"quantity": 1}, headers=headers
        )
        self.app.extensions["payment_simulator"] = lambda _amount: {
            "status": "declined",
            "reference": "sim-declined",
        }

        response = self.client.post("/api/checkout", headers=headers)
        self.assertEqual(response.status_code, 402)
        self.assertEqual(self.client.get("/api/cart", headers=headers).json["items"][0]["quantity"], 1)
        self.assertEqual(self.client.get("/api/orders", headers=headers).json["orders"], [])

    def test_registration_validation_and_logout(self):
        invalid = self.client.post(
            "/api/auth/register",
            json={"name": "Buyer", "email": "not-an-email", "password": "short"},
        )
        self.assertEqual(invalid.status_code, 400)
        self.assertEqual(self.register().status_code, 201)
        _, headers = self.login()
        self.assertEqual(self.client.post("/api/auth/logout", headers=headers).status_code, 204)
        self.assertEqual(self.client.get("/api/cart", headers=headers).status_code, 401)


if __name__ == "__main__":
    unittest.main()
