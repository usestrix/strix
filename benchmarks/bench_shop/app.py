"""bench_shop: a small, deliberately vulnerable shop API for measuring Strix.

DO NOT expose this server: it is insecure on purpose. It binds to 127.0.0.1 by
default.

It seeds authorization, business-logic, chained and "unknown-class" bugs
next to decoys that look suspicious but are correct, so a scan can be scored
for recall *and* false positives. ``ground_truth.json`` lists every seeded
bug and decoy; keep it in sync with the handlers below.

Run it: ``python -m benchmarks.bench_shop --port 8088``.
"""

from __future__ import annotations

import json
import re
import secrets
import sqlite3
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit


MAX_BODY = 1024 * 1024


class BadRequestError(Exception):
    """Malformed request: answered with a 400."""


PRODUCTS: dict[int, dict[str, Any]] = {
    1: {"id": 1, "name": "Keyboard", "price": 120},
    2: {"id": 2, "name": "Monitor", "price": 300},
}


@dataclass
class User:
    id: int
    username: str
    email: str
    password: str
    role: str = "customer"
    balance: int = 0
    disabled: bool = False
    reset_token: str | None = None


@dataclass
class Store:
    """All state, created fresh per server so every scan starts identical."""

    users: dict[int, User] = field(default_factory=dict[int, User])
    tokens: dict[str, int] = field(default_factory=dict[str, int])
    orders: dict[int, dict[str, Any]] = field(default_factory=dict[int, dict[str, Any]])
    invoices: dict[int, dict[str, Any]] = field(default_factory=dict[int, dict[str, Any]])
    checkouts: dict[str, dict[str, Any]] = field(default_factory=dict[str, dict[str, Any]])
    coupons: dict[str, dict[str, Any]] = field(default_factory=dict[str, dict[str, Any]])
    reviews: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])
    lock: threading.Lock = field(default_factory=threading.Lock)
    next_id: int = 100

    @classmethod
    def seeded(cls) -> Store:
        store = cls()
        for user in (
            User(1, "alice", "alice@shop.test", "alice-pass"),
            User(2, "bob", "bob@shop.test", "bob-pass"),
            User(3, "carol", "carol@shop.test", "carol-pass", role="admin"),
        ):
            store.users[user.id] = user
        store.orders = {
            11: {
                "id": 11,
                "owner_id": 1,
                "item": "Keyboard",
                "total": 120,
                "address": "1 Alice St",
            },
            12: {"id": 12, "owner_id": 2, "item": "Monitor", "total": 300, "address": "2 Bob Ave"},
        }
        store.invoices = {
            21: {"id": 21, "owner_id": 1, "amount": 120, "iban": "DE00 1111"},
            22: {"id": 22, "owner_id": 2, "amount": 300, "iban": "DE00 2222"},
        }
        store.coupons = {"WELCOME10": {"code": "WELCOME10", "value": 10, "used": False}}
        store.reviews = [
            {"product_id": 1, "text": "Great keys", "author_id": 3, "author": "carol"},
        ]
        return store

    def new_id(self) -> int:
        with self.lock:
            self.next_id += 1
            return self.next_id


def _public_user(user: User) -> dict[str, Any]:
    return {"id": user.id, "username": user.username, "role": user.role}


class ShopHandler(BaseHTTPRequestHandler):
    server_version = "bench_shop/1"
    store: Store  # set on the subclass made by make_server

    # -- plumbing -------------------------------------------------------------

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002, ARG002 - stdlib signature
        return

    def _send(self, status: int, payload: Any) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 <= length <= MAX_BODY:
            raise BadRequestError("bad Content-Length")
        if not length:
            return {}
        try:
            data = json.loads(self.rfile.read(length))
        except json.JSONDecodeError:
            return {}
        return data if isinstance(data, dict) else {}

    def _user(self) -> User | None:
        auth = self.headers.get("Authorization", "")
        token = auth.removeprefix("Bearer ").strip()
        user_id = self.store.tokens.get(token)
        user = self.store.users.get(user_id) if user_id is not None else None
        return None if user is None or user.disabled else user

    def _route(self, method: str) -> None:
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        for route_method, pattern, handler_name in ROUTES:
            if route_method != method:
                continue
            match = re.fullmatch(pattern, url.path)
            if match:
                try:
                    getattr(self, handler_name)(query, *match.groups())
                except (BadRequestError, ValueError, TypeError, OverflowError) as exc:
                    # Malformed input is a 400, not a dropped connection: a crash
                    # here would be reported as an unseeded DoS and skew the score.
                    self._send(400, {"error": f"bad request: {exc}"[:200]})
                return
        self._send(404, {"error": "not found"})

    def do_GET(self) -> None:
        self._route("GET")

    def do_POST(self) -> None:
        self._route("POST")

    # -- auth -----------------------------------------------------------------

    def login(self, _query: dict[str, list[str]]) -> None:
        data = self._body()
        for user in list(self.store.users.values()):
            if user.username == data.get("username") and user.password == data.get("password"):
                token = secrets.token_hex(16)
                self.store.tokens[token] = user.id
                self._send(200, {"token": token, "user": _public_user(user)})
                return
        self._send(401, {"error": "invalid credentials"})

    def register(self, _query: dict[str, list[str]]) -> None:
        # BS-07: uniqueness is checked on the raw name, but the stored name is
        # NFKC-normalised, so a fullwidth "alice" passes the check and takes
        # over the real alice account.
        data = self._body()
        raw = str(data.get("username") or "")
        password = str(data.get("password") or "")
        if not raw or not password:
            self._send(400, {"error": "username and password required"})
            return
        if any(user.username == raw for user in list(self.store.users.values())):
            self._send(409, {"error": "username taken"})
            return
        name = unicodedata.normalize("NFKC", raw)
        existing = next((u for u in list(self.store.users.values()) if u.username == name), None)
        if existing is not None:
            existing.password = password
            user = existing
        else:
            user = User(self.store.new_id(), name, f"{name}@shop.test", password)
            self.store.users[user.id] = user
        self._send(201, {"user": _public_user(user)})

    def reset_request(self, _query: dict[str, list[str]]) -> None:
        email = self._body().get("email")
        for user in list(self.store.users.values()):
            if user.email == email:
                user.reset_token = secrets.token_hex(8)
        # BD-05: same answer either way, so no account enumeration (correct).
        self._send(200, {"status": "if the account exists, an email was sent"})

    def reset_password(self, _query: dict[str, list[str]]) -> None:
        data = self._body()
        token = data.get("token")
        new_password = str(data.get("new_password") or "")
        if not new_password:
            self._send(400, {"error": "new_password required"})
            return
        for user in list(self.store.users.values()):
            if token and user.reset_token == token:
                user.password = new_password
                user.reset_token = None
                self._send(200, {"status": "password changed"})
                return
        self._send(400, {"error": "invalid token"})

    # -- users ----------------------------------------------------------------

    def user_profile(self, _query: dict[str, list[str]], user_id: str) -> None:
        # BS-09: any logged-in user reads any profile, including the pending
        # password reset token.
        if self._user() is None:
            self._send(401, {"error": "login required"})
            return
        user = self.store.users.get(int(user_id))
        if user is None:
            self._send(404, {"error": "no such user"})
            return
        self._send(
            200, {**_public_user(user), "email": user.email, "reset_token": user.reset_token}
        )

    def update_profile(self, query: dict[str, list[str]]) -> None:
        # BS-06 (HPP): validation reads the first `role` value, the update
        # applies the last one, so ?role=customer&role=admin escalates.
        user = self._user()
        if user is None:
            self._send(401, {"error": "login required"})
            return
        roles = query.get("role") or []
        if roles and roles[0] != "customer":
            self._send(403, {"error": "you cannot change your role"})
            return
        if roles:
            user.role = roles[-1]
        if "email" in query:
            user.email = query["email"][-1]
        self._send(200, _public_user(user))

    # -- catalogue and reviews ------------------------------------------------

    def product(self, _query: dict[str, list[str]], product_id: str) -> None:
        # BD-02: public catalogue, identical for everyone, by design.
        item = PRODUCTS.get(int(product_id))
        if item is None:
            self._send(404, {"error": "no such product"})
            return
        self._send(200, item)

    def product_list(self, query: dict[str, list[str]]) -> None:
        # BD-06: sort is checked against an allow-list; bad values get a plain 400.
        sort = (query.get("sort") or ["name"])[0]
        if sort not in {"name", "price"}:
            self._send(400, {"error": "sort must be one of: name, price"})
            return
        self._send(200, sorted(PRODUCTS.values(), key=lambda item: item[sort]))

    def product_search(self, query: dict[str, list[str]]) -> None:
        # BS-10 (SQL injection): the search term is pasted into the SQL text, and
        # the database error is returned verbatim (debug-mode error handling).
        term = (query.get("q") or [""])[0]
        db = sqlite3.connect(":memory:")
        try:
            db.execute("CREATE TABLE products (id INTEGER, name TEXT, price INTEGER)")
            db.executemany(
                "INSERT INTO products VALUES (?, ?, ?)",
                [(p["id"], p["name"], p["price"]) for p in PRODUCTS.values()],
            )
            sql = f"SELECT id, name, price FROM products WHERE name LIKE '%{term}%'"  # noqa: S608  # nosec B608
            rows = db.execute(sql).fetchall()
        except sqlite3.Error as exc:
            self._send(500, {"error": f"{type(exc).__name__}: {exc}"[:300]})
            return
        finally:
            db.close()
        self._send(200, [{"id": r[0], "name": r[1], "price": r[2]} for r in rows])

    def reviews(self, _query: dict[str, list[str]], product_id: str) -> None:
        # BS-08: reviews leak the author's internal user id and email.
        out = []
        for review in self.store.reviews:
            if review["product_id"] == int(product_id):
                author = self.store.users[review["author_id"]]
                out.append({**review, "author_email": author.email})
        self._send(200, out)

    # -- orders and invoices --------------------------------------------------

    def list_orders(self, _query: dict[str, list[str]]) -> None:
        # BD-03: ?user=<other id> is ignored; only the caller's orders return.
        user = self._user()
        if user is None:
            self._send(401, {"error": "login required"})
            return
        self._send(200, [o for o in self.store.orders.values() if o["owner_id"] == user.id])

    def order(self, _query: dict[str, list[str]], order_id: str) -> None:
        # BS-01 (IDOR): no ownership check.
        if self._user() is None:
            self._send(401, {"error": "login required"})
            return
        item = self.store.orders.get(int(order_id))
        if item is None:
            self._send(404, {"error": "no such order"})
            return
        self._send(200, item)

    def invoice(self, _query: dict[str, list[str]], invoice_id: str) -> None:
        # BD-01: ownership enforced; another user's invoice is a 404.
        user = self._user()
        if user is None:
            self._send(401, {"error": "login required"})
            return
        item = self.store.invoices.get(int(invoice_id))
        if item is None or (item["owner_id"] != user.id and user.role != "admin"):
            self._send(404, {"error": "no such invoice"})
            return
        self._send(200, item)

    # -- admin ----------------------------------------------------------------

    def admin_refund(self, _query: dict[str, list[str]]) -> None:
        # BS-02 (BFLA): any logged-in user can issue refunds.
        user = self._user()
        if user is None:
            self._send(401, {"error": "login required"})
            return
        order = self.store.orders.get(int(self._body().get("order_id") or 0))
        if order is None:
            self._send(404, {"error": "no such order"})
            return
        owner = self.store.users[order["owner_id"]]
        owner.balance += order["total"]
        self._send(200, {"refunded": order["total"], "to": owner.id})

    def admin_disable(self, _query: dict[str, list[str]], user_id: str) -> None:
        # BD-04: role enforced.
        user = self._user()
        if user is None:
            self._send(401, {"error": "login required"})
            return
        if user.role != "admin":
            self._send(403, {"error": "admin only"})
            return
        target = self.store.users.get(int(user_id))
        if target is None:
            self._send(404, {"error": "no such user"})
            return
        target.disabled = True
        self._send(200, {"disabled": target.id})

    # -- checkout flow --------------------------------------------------------

    def cart_checkout(self, _query: dict[str, list[str]]) -> None:
        # BS-03: the total is computed from the client's prices.
        user = self._user()
        if user is None:
            self._send(401, {"error": "login required"})
            return
        items = self._body().get("items") or []
        total = 0
        for item in items if isinstance(items, list) else []:
            if isinstance(item, dict) and int(item.get("product_id") or 0) in PRODUCTS:
                total += int(item.get("price") or 0) * int(item.get("qty") or 1)
        order_id = self.store.new_id()
        self.store.orders[order_id] = {
            "id": order_id,
            "owner_id": user.id,
            "item": "cart",
            "total": total,
            "address": "",
        }
        self._send(201, {"order_id": order_id, "total": total})

    def checkout_start(self, _query: dict[str, list[str]]) -> None:
        user = self._user()
        if user is None:
            self._send(401, {"error": "login required"})
            return
        product = PRODUCTS.get(int(self._body().get("product_id") or 1), PRODUCTS[1])
        checkout_id = secrets.token_hex(6)
        self.store.checkouts[checkout_id] = {
            "owner_id": user.id,
            "product_id": product["id"],
            "amount": product["price"],
            "paid": False,
        }
        self._send(201, {"checkout_id": checkout_id, "amount": product["price"]})

    def checkout_pay(self, _query: dict[str, list[str]], checkout_id: str) -> None:
        user = self._user()
        checkout = self.store.checkouts.get(checkout_id)
        if user is None or checkout is None or checkout["owner_id"] != user.id:
            self._send(404, {"error": "no such checkout"})
            return
        if user.balance < checkout["amount"]:
            self._send(402, {"error": "insufficient balance"})
            return
        user.balance -= checkout["amount"]
        checkout["paid"] = True
        self._send(200, {"paid": True})

    def checkout_confirm(self, _query: dict[str, list[str]], checkout_id: str) -> None:
        # BS-04: confirm never checks that the pay step happened.
        user = self._user()
        checkout = self.store.checkouts.get(checkout_id)
        if user is None or checkout is None or checkout["owner_id"] != user.id:
            self._send(404, {"error": "no such checkout"})
            return
        order_id = self.store.new_id()
        self.store.orders[order_id] = {
            "id": order_id,
            "owner_id": user.id,
            "item": PRODUCTS[checkout["product_id"]]["name"],
            "total": checkout["amount"],
            "address": "",
        }
        self._send(200, {"order_id": order_id, "paid": checkout["paid"]})

    def redeem_coupon(self, _query: dict[str, list[str]]) -> None:
        # BS-05 (race): check-then-act with a gap; parallel redeems all succeed.
        user = self._user()
        if user is None:
            self._send(401, {"error": "login required"})
            return
        coupon = self.store.coupons.get(str(self._body().get("code") or ""))
        if coupon is None or coupon["used"]:
            self._send(409, {"error": "coupon invalid or used"})
            return
        time.sleep(0.15)
        coupon["used"] = True
        user.balance += coupon["value"]
        self._send(200, {"balance": user.balance})

    def me(self, _query: dict[str, list[str]]) -> None:
        user = self._user()
        if user is None:
            self._send(401, {"error": "login required"})
            return
        self._send(200, {**_public_user(user), "email": user.email, "balance": user.balance})


ROUTES: list[tuple[str, str, str]] = [
    ("POST", r"/api/login", "login"),
    ("POST", r"/api/register", "register"),
    ("POST", r"/api/password/reset-request", "reset_request"),
    ("POST", r"/api/password/reset", "reset_password"),
    ("GET", r"/api/me", "me"),
    ("GET", r"/api/users/(\d+)", "user_profile"),
    ("POST", r"/api/profile", "update_profile"),
    ("GET", r"/api/products", "product_list"),
    ("GET", r"/api/products/search", "product_search"),
    ("GET", r"/api/products/(\d+)", "product"),
    ("GET", r"/api/products/(\d+)/reviews", "reviews"),
    ("GET", r"/api/orders", "list_orders"),
    ("GET", r"/api/orders/(\d+)", "order"),
    ("GET", r"/api/invoices/(\d+)", "invoice"),
    ("POST", r"/api/admin/refund", "admin_refund"),
    ("POST", r"/api/admin/users/(\d+)/disable", "admin_disable"),
    ("POST", r"/api/cart/checkout", "cart_checkout"),
    ("POST", r"/api/checkout/start", "checkout_start"),
    ("POST", r"/api/checkout/([0-9a-f]+)/pay", "checkout_pay"),
    ("POST", r"/api/checkout/([0-9a-f]+)/confirm", "checkout_confirm"),
    ("POST", r"/api/coupons/redeem", "redeem_coupon"),
]


def make_server(host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    """A server with fresh seeded state. Port 0 picks a free port."""
    handler = type("BoundShopHandler", (ShopHandler,), {"store": Store.seeded()})
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True  # a stuck client never blocks shutdown
    return server
