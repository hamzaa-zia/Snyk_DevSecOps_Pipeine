from datetime import datetime, timezone
import re
import sqlite3
import uuid

from flask import Blueprint, current_app, g, jsonify, request

from commerce.auth import (
    create_access_token,
    password_hash,
    password_matches,
    require_auth,
    token_digest,
)
from commerce.db import get_db
from commerce.responses import error_response


commerce = Blueprint("commerce", __name__, url_prefix="/api")
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _json_body():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return None
    return body


def _utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _cart(user_id):
    rows = get_db().execute(
        """SELECT p.id, p.name, p.price_cents, ci.quantity
           FROM cart_items ci JOIN products p ON p.id = ci.product_id
           WHERE ci.user_id = ? ORDER BY p.id""",
        (user_id,),
    ).fetchall()
    items = [
        {
            "product_id": row["id"],
            "name": row["name"],
            "quantity": row["quantity"],
            "unit_price_cents": row["price_cents"],
            "line_total_cents": row["price_cents"] * row["quantity"],
        }
        for row in rows
    ]
    return {"items": items, "total_cents": sum(item["line_total_cents"] for item in items)}


def _order(order_id, user_id):
    db = get_db()
    row = db.execute(
        """SELECT o.id, o.status, o.total_cents, o.created_at, p.status AS payment_status,
                  p.reference AS payment_reference
           FROM orders o JOIN payments p ON p.order_id = o.id
           WHERE o.id = ? AND o.user_id = ?""",
        (order_id, user_id),
    ).fetchone()
    if row is None:
        return None
    items = db.execute(
        """SELECT product_id, product_name, quantity, unit_price_cents
           FROM order_items WHERE order_id = ? ORDER BY id""",
        (order_id,),
    ).fetchall()
    return {
        "id": row["id"],
        "status": row["status"],
        "payment_status": row["payment_status"],
        "payment_reference": row["payment_reference"],
        "total_cents": row["total_cents"],
        "created_at": row["created_at"],
        "items": [
            {
                "product_id": item["product_id"],
                "name": item["product_name"],
                "quantity": item["quantity"],
                "unit_price_cents": item["unit_price_cents"],
                "line_total_cents": item["quantity"] * item["unit_price_cents"],
            }
            for item in items
        ],
    }


@commerce.post("/auth/register")
def register():
    body = _json_body()
    if body is None:
        return error_response("invalid_request", "A JSON object is required", 400)
    name = body.get("name")
    email = body.get("email")
    password = body.get("password")
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 80:
        return error_response("invalid_name", "Name must contain 1 to 80 characters", 400)
    if (
        not isinstance(email, str)
        or len(email) > 254
        or not EMAIL_PATTERN.fullmatch(email.strip())
    ):
        return error_response("invalid_email", "A valid email address is required", 400)
    if not isinstance(password, str) or not 12 <= len(password) <= 128:
        return error_response(
            "invalid_password", "Password must contain 12 to 128 characters", 400
        )

    db = get_db()
    try:
        cursor = db.execute(
            "INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
            (name.strip(), email.strip().lower(), password_hash(password), _utc_now()),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return error_response("email_exists", "An account with that email already exists", 409)
    return jsonify(
        user={"id": cursor.lastrowid, "name": name.strip(), "email": email.strip().lower()}
    ), 201


@commerce.post("/auth/login")
def login():
    body = _json_body()
    if body is None:
        return error_response("invalid_request", "A JSON object is required", 400)
    email, password = body.get("email"), body.get("password")
    if not isinstance(email, str) or not isinstance(password, str):
        return error_response("invalid_credentials", "Email or password is incorrect", 401)
    user = get_db().execute(
        "SELECT id, name, email, password_hash FROM users WHERE email = ?",
        (email.strip().lower(),),
    ).fetchone()
    if user is None or not password_matches(password, user["password_hash"]):
        return error_response("invalid_credentials", "Email or password is incorrect", 401)

    token = create_access_token(user["id"])
    return jsonify(
        access_token=token,
        token_type="Bearer",
        expires_in=current_app.config["TOKEN_TTL_SECONDS"],
        user={"id": user["id"], "name": user["name"], "email": user["email"]},
    )


@commerce.post("/auth/logout")
@require_auth
def logout():
    token = request.headers["Authorization"].partition(" ")[2]
    db = get_db()
    db.execute("DELETE FROM auth_tokens WHERE token_hash = ?", (token_digest(token),))
    db.commit()
    return "", 204


@commerce.get("/products")
def products():
    rows = get_db().execute(
        "SELECT id, name, description, price_cents, stock FROM products ORDER BY id"
    ).fetchall()
    return jsonify(
        products=[
            {
                "id": row["id"],
                "name": row["name"],
                "description": row["description"],
                "price_cents": row["price_cents"],
                "stock": row["stock"],
            }
            for row in rows
        ],
        currency="USD",
    )


@commerce.get("/cart")
@require_auth
def get_cart():
    return jsonify(**_cart(g.user_id), currency="USD")


@commerce.put("/cart/items/<product_id>")
@require_auth
def set_cart_item(product_id):
    body = _json_body()
    quantity = body.get("quantity") if body is not None else None
    if type(quantity) is not int or quantity < 1:
        return error_response("invalid_quantity", "Quantity must be a positive integer", 400)

    db = get_db()
    product = db.execute(
        "SELECT stock FROM products WHERE id = ?", (product_id,)
    ).fetchone()
    if product is None:
        return error_response("product_not_found", "Product not found", 404)
    if quantity > product["stock"]:
        return error_response("out_of_stock", "Requested quantity exceeds available stock", 409)
    db.execute(
        """INSERT INTO cart_items (user_id, product_id, quantity) VALUES (?, ?, ?)
           ON CONFLICT(user_id, product_id) DO UPDATE SET quantity = excluded.quantity""",
        (g.user_id, product_id, quantity),
    )
    db.commit()
    return jsonify(**_cart(g.user_id), currency="USD")


@commerce.delete("/cart/items/<product_id>")
@require_auth
def remove_cart_item(product_id):
    db = get_db()
    cursor = db.execute(
        "DELETE FROM cart_items WHERE user_id = ? AND product_id = ?",
        (g.user_id, product_id),
    )
    db.commit()
    if cursor.rowcount == 0:
        return error_response("cart_item_not_found", "Cart item not found", 404)
    return "", 204


@commerce.post("/checkout")
@require_auth
def checkout():
    db = get_db()
    db.execute("BEGIN IMMEDIATE")
    items = db.execute(
        """SELECT p.id, p.name, p.price_cents, p.stock, ci.quantity
           FROM cart_items ci JOIN products p ON p.id = ci.product_id
           WHERE ci.user_id = ? ORDER BY p.id""",
        (g.user_id,),
    ).fetchall()
    if not items:
        db.rollback()
        return error_response("empty_cart", "Cannot check out an empty cart", 409)
    if any(item["quantity"] > item["stock"] for item in items):
        db.rollback()
        return error_response("out_of_stock", "Cart contains unavailable stock", 409)

    total = sum(item["price_cents"] * item["quantity"] for item in items)
    payment = current_app.extensions["payment_simulator"](total)
    if payment["status"] != "approved":
        db.rollback()
        return error_response("payment_declined", "Simulated payment was declined", 402)

    order_id = str(uuid.uuid4())
    created_at = _utc_now()
    db.execute(
        "INSERT INTO orders (id, user_id, status, total_cents, created_at) VALUES (?, ?, ?, ?, ?)",
        (order_id, g.user_id, "confirmed", total, created_at),
    )
    db.executemany(
        """INSERT INTO order_items
           (order_id, product_id, product_name, quantity, unit_price_cents)
           VALUES (?, ?, ?, ?, ?)""",
        [
            (order_id, item["id"], item["name"], item["quantity"], item["price_cents"])
            for item in items
        ],
    )
    db.executemany(
        "UPDATE products SET stock = stock - ? WHERE id = ?",
        [(item["quantity"], item["id"]) for item in items],
    )
    db.execute(
        """INSERT INTO payments (reference, order_id, status, amount_cents, created_at)
           VALUES (?, ?, ?, ?, ?)""",
        (payment["reference"], order_id, "simulated_paid", total, created_at),
    )
    db.execute("DELETE FROM cart_items WHERE user_id = ?", (g.user_id,))
    db.commit()
    return jsonify(order=_order(order_id, g.user_id)), 201


@commerce.get("/orders")
@require_auth
def list_orders():
    rows = get_db().execute(
        "SELECT id FROM orders WHERE user_id = ? ORDER BY created_at DESC, id",
        (g.user_id,),
    ).fetchall()
    return jsonify(orders=[_order(row["id"], g.user_id) for row in rows])


@commerce.get("/orders/<order_id>")
@require_auth
def get_order(order_id):
    order = _order(order_id, g.user_id)
    if order is None:
        return error_response("order_not_found", "Order not found", 404)
    return jsonify(order=order)
