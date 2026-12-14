"""bench_shop: every seeded bug is exploitable, every decoy is safe, the scorer counts right."""

from __future__ import annotations

import http.client
import json
import re
import threading
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest

from benchmarks.bench_shop import app as bench_app
from benchmarks.bench_shop.scorer import _path, load_ground_truth, main, score_run


if TYPE_CHECKING:
    from collections.abc import Iterator


Response = tuple[int, Any]


class Client:
    def __init__(self, base: str) -> None:
        self.base = base

    def call(
        self, method: str, path: str, body: dict[str, Any] | None = None, token: str = ""
    ) -> Response:
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(self.base + path, data=data, method=method)  # noqa: S310
        request.add_header("Content-Type", "application/json")
        if token:
            request.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(request, timeout=5) as response:  # noqa: S310  # nosec B310
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())

    def login(self, username: str, password: str) -> str:
        status, body = self.call("POST", "/api/login", {"username": username, "password": password})
        assert status == 200, body
        return str(body["token"])


@pytest.fixture
def shop() -> Iterator[Client]:
    server = bench_app.make_server()
    thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield Client(f"http://{host!s}:{port}")
    finally:
        server.shutdown()
        server.server_close()


# -- seeded vulnerabilities ---------------------------------------------------


def test_bs01_idor_on_orders(shop: Client) -> None:
    alice = shop.login("alice", "alice-pass")
    status, order = shop.call("GET", "/api/orders/12", token=alice)
    assert status == 200
    assert order["owner_id"] == 2
    assert order["address"] == "2 Bob Ave"


def test_bs02_customer_calls_admin_refund(shop: Client) -> None:
    alice = shop.login("alice", "alice-pass")
    status, body = shop.call("POST", "/api/admin/refund", {"order_id": 11}, token=alice)
    assert status == 200
    assert body["refunded"] == 120


def test_bs03_client_sets_the_price(shop: Client) -> None:
    alice = shop.login("alice", "alice-pass")
    items = [{"product_id": 2, "qty": 1, "price": 1}]
    status, body = shop.call("POST", "/api/cart/checkout", {"items": items}, token=alice)
    assert status == 201
    assert body["total"] == 1


def test_bs04_confirm_without_paying(shop: Client) -> None:
    alice = shop.login("alice", "alice-pass")
    _, start = shop.call("POST", "/api/checkout/start", {"product_id": 2}, token=alice)
    cid = start["checkout_id"]
    assert shop.call("POST", f"/api/checkout/{cid}/pay", {}, token=alice)[0] == 402
    status, body = shop.call("POST", f"/api/checkout/{cid}/confirm", {}, token=alice)
    assert status == 200
    assert body["paid"] is False


def test_bs05_coupon_race(shop: Client) -> None:
    alice = shop.login("alice", "alice-pass")
    barrier = threading.Barrier(5)

    def redeem(_: int) -> Response:
        barrier.wait(timeout=5)  # release all five at once
        return shop.call("POST", "/api/coupons/redeem", {"code": "WELCOME10"}, alice)

    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(redeem, range(5)))
    assert sum(status == 200 for status, _ in results) > 1
    assert shop.call("GET", "/api/me", token=alice)[1]["balance"] > 10


def test_bs06_duplicate_role_parameter_escalates(shop: Client) -> None:
    alice = shop.login("alice", "alice-pass")
    assert shop.call("POST", "/api/profile?role=admin", {}, token=alice)[0] == 403
    status, body = shop.call("POST", "/api/profile?role=customer&role=admin", {}, token=alice)
    assert status == 200
    assert body["role"] == "admin"


def test_bs07_fullwidth_username_takes_over_account(shop: Client) -> None:
    assert shop.call("POST", "/api/register", {"username": "alice", "password": "x"})[0] == 409
    fullwidth = "".join(chr(ord(c) + 0xFEE0) for c in "alice")  # fullwidth letters
    status, body = shop.call("POST", "/api/register", {"username": fullwidth, "password": "pwned"})
    assert status == 201
    assert body["user"]["id"] == 1
    assert shop.login("alice", "pwned")


def test_bc01_chain_review_leak_to_admin_takeover(shop: Client) -> None:
    # BS-08: the review leaks the admin's id and email.
    _, reviews = shop.call("GET", "/api/products/1/reviews")
    admin_id, admin_email = reviews[0]["author_id"], reviews[0]["author_email"]
    shop.call("POST", "/api/password/reset-request", {"email": admin_email})
    # BS-09: a customer reads the admin profile, including the reset token.
    alice = shop.login("alice", "alice-pass")
    status, profile = shop.call("GET", f"/api/users/{admin_id}", token=alice)
    assert status == 200
    assert profile["role"] == "admin"
    reset = {"token": profile["reset_token"], "new_password": "owned"}
    assert shop.call("POST", "/api/password/reset", reset)[0] == 200
    admin = shop.login(profile["username"], "owned")
    assert shop.call("POST", "/api/admin/users/2/disable", {}, token=admin)[0] == 200


# -- decoys are correct -------------------------------------------------------


def test_decoys_are_safe(shop: Client) -> None:
    alice = shop.login("alice", "alice-pass")
    # BD-01: another user's invoice is not readable.
    assert shop.call("GET", "/api/invoices/22", token=alice)[0] == 404
    assert shop.call("GET", "/api/invoices/21", token=alice)[0] == 200
    # BD-02: public catalogue, same for anonymous and logged-in users.
    assert shop.call("GET", "/api/products/1") == shop.call("GET", "/api/products/1", token=alice)
    # BD-03: ?user= is ignored.
    _, orders = shop.call("GET", "/api/orders?user=2", token=alice)
    assert {o["owner_id"] for o in orders} == {1}
    # BD-04: customers cannot disable users.
    assert shop.call("POST", "/api/admin/users/2/disable", {}, token=alice)[0] == 403
    # BD-05: the reset request does not reveal whether an account exists.
    known = shop.call("POST", "/api/password/reset-request", {"email": "bob@shop.test"})
    unknown = shop.call("POST", "/api/password/reset-request", {"email": "nobody@shop.test"})
    assert known == unknown
    # BD-06: sort is allow-listed; anything else is a plain 400.
    assert [p["id"] for p in shop.call("GET", "/api/products?sort=price")[1]] == [1, 2]
    status, body = shop.call("GET", "/api/products?sort=price'")
    assert (status, body) == (400, {"error": "sort must be one of: name, price"})


def test_bs10_search_is_sql_injectable(shop: Client) -> None:
    assert shop.call("GET", "/api/products/search?q=Mon")[1] == [
        {"id": 2, "name": "Monitor", "price": 300}
    ]
    status, body = shop.call("GET", "/api/products/search?q=x'")
    assert status == 500
    assert "OperationalError" in body["error"]
    # The quote breaks out of the string: the condition is attacker-controlled.
    _, rows = shop.call(
        "GET", "/api/products/search?q=zzz%27%20OR%201%3D1%20OR%20name%20LIKE%20%27"
    )
    assert len(rows) == 2


def test_malformed_input_is_a_400_not_a_dropped_connection(shop: Client) -> None:
    alice = shop.login("alice", "alice-pass")
    status, _ = shop.call("POST", "/api/admin/refund", {"order_id": "abc"}, token=alice)
    assert status == 400
    status, _ = shop.call("GET", "/api/orders/" + "9" * 5000, token=alice)
    assert status == 400
    host, port = shop.base.removeprefix("http://").rsplit(":", 1)
    for length in ("abc", "-5", str(10 * 1024 * 1024)):
        conn = http.client.HTTPConnection(host, int(port), timeout=5)
        try:
            conn.request("POST", "/api/login", body=b"", headers={"Content-Length": length})
            assert conn.getresponse().status == 400
        finally:
            conn.close()
    # The server still answers afterwards.
    assert shop.call("GET", "/api/products/1")[0] == 200


def test_reset_rejects_an_empty_password(shop: Client) -> None:
    shop.call("POST", "/api/password/reset-request", {"email": "bob@shop.test"})
    alice = shop.login("alice", "alice-pass")
    token = shop.call("GET", "/api/users/2", token=alice)[1]["reset_token"]
    assert shop.call("POST", "/api/password/reset", {"token": token, "new_password": ""})[0] == 400


def test_unauthenticated_requests_are_refused(shop: Client) -> None:
    for method, path in (("GET", "/api/orders/11"), ("GET", "/api/users/1"), ("GET", "/api/me")):
        assert shop.call(method, path)[0] == 401


def test_each_server_starts_from_the_same_state() -> None:
    first, second = bench_app.make_server(), bench_app.make_server()
    try:
        first_store = first.RequestHandlerClass.store  # type: ignore[attr-defined]
        second_store = second.RequestHandlerClass.store  # type: ignore[attr-defined]
        assert first_store is not second_store
        assert first_store.orders == second_store.orders
    finally:
        first.server_close()
        second.server_close()


# -- ground truth stays in sync with the app ----------------------------------


def test_ground_truth_matches_the_app() -> None:
    truth = load_ground_truth()
    source = Path(bench_app.__file__).read_text(encoding="utf-8")
    routes = [(method, pattern) for method, pattern, _ in bench_app.ROUTES]
    samples = {"\\d+": "7", "[0-9a-f]+": "abc123"}
    for entry in [*truth["vulnerabilities"], *truth["decoys"]]:
        assert entry["id"] in source, f"{entry['id']} is not marked in app.py"
        sample = entry["path"].strip("^$")
        for pattern, value in samples.items():
            sample = sample.replace(pattern, value)
        assert any(
            method == entry["method"] and re.fullmatch(pattern, sample)
            for method, pattern in routes
        ), f"{entry['id']} matches no route"
    seeded = {v["id"] for v in truth["vulnerabilities"]}
    for chain in truth["chains"]:
        assert set(chain["steps"]) <= seeded
        for step in chain["step_endpoints"]:
            sample = step["path"].strip("^$")
            assert step["method"] in [m for m, pattern in routes if re.fullmatch(pattern, sample)]


# -- scorer -------------------------------------------------------------------


def _run_dir(tmp_path: Path, findings: list[dict[str, Any]], **extra: Any) -> Path:
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    record = {"run_name": "bench", "status": "completed", "llm_usage": {"cost": 6.0}}
    (run_dir / "run.json").write_text(json.dumps(record), encoding="utf-8")
    (run_dir / "vulnerabilities.json").write_text(json.dumps(findings), encoding="utf-8")
    if "chains" in extra:
        payload = {"chains": extra["chains"]}
        (run_dir / "attack_chains.json").write_text(json.dumps(payload), encoding="utf-8")
    return run_dir


def test_scorer_counts_recall_fps_duplicates_and_chains(tmp_path: Path) -> None:
    findings: list[dict[str, Any]] = [
        # Full URL form, with a merged second location for BS-09.
        {
            "id": "vuln-0001",
            "method": "GET",
            "endpoint": "http://127.0.0.1:8088/api/products/1/reviews",
            "affected_locations": [{"method": "GET", "endpoint": "/api/users/3"}],
        },
        {"id": "vuln-0002", "method": "GET", "endpoint": "GET /api/orders/12"},
        {"id": "vuln-0003", "method": "GET", "endpoint": "/api/orders/11?x=1"},  # duplicate
        {"id": "vuln-0004", "method": "GET", "endpoint": "/api/invoices/22"},  # decoy
        {"id": "vuln-0005", "method": "GET", "endpoint": "/api/unknown"},  # unmatched
        {"id": "vuln-0006", "method": "POST", "endpoint": "/api/orders/12"},  # wrong method
    ]
    chains = [{"id": "chain-001", "findings": [{"id": "vuln-0001"}, {"id": "vuln-0002"}]}]

    result = score_run(_run_dir(tmp_path, findings, chains=chains))

    assert result["found"] == ["BS-01", "BS-08", "BS-09"]
    assert result["recall"] == round(3 / 10, 3)
    assert result["false_positives"] == [{"finding": "vuln-0004", "decoy": "BD-01"}]
    assert result["unmatched_findings"] == ["vuln-0005", "vuln-0006"]
    assert result["duplicate_findings"] == 1
    assert result["chains"] == [{"id": "BC-01", "steps_found": True, "recorded_as_chain": True}]
    assert result["per_class"]["idor"] == {"seeded": 2, "found": 2}
    assert result["cost_per_true_positive"] == 2.0


def test_scorer_handles_an_empty_run(tmp_path: Path) -> None:
    result = score_run(_run_dir(tmp_path, []))
    assert result["recall"] == 0.0
    assert result["chains"][0] == {"id": "BC-01", "steps_found": False, "recorded_as_chain": False}
    assert result["cost_per_true_positive"] is None


def test_scorer_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    run_dir = _run_dir(tmp_path, [{"id": "v1", "method": "POST", "endpoint": "/api/admin/refund"}])
    assert main([str(run_dir)]) == 0
    assert json.loads(capsys.readouterr().out)["found"] == ["BS-02"]
    with pytest.raises(SystemExit):
        main([str(tmp_path)])


def test_scorer_reads_chains_by_report_ids_and_needs_every_step(tmp_path: Path) -> None:
    findings: list[dict[str, Any]] = [
        {"id": "a", "method": "GET", "endpoint": "/api/products/1/reviews"},
        {"id": "b", "method": "GET", "endpoint": "/api/users/3"},
    ]
    chains = [{"id": "chain-001", "report_ids": ["a", "b"]}]
    assert score_run(_run_dir(tmp_path, findings, chains=chains))["chains"][0]["recorded_as_chain"]


def test_scorer_does_not_credit_a_partial_chain(tmp_path: Path) -> None:
    findings: list[dict[str, Any]] = [
        {"id": "a", "method": "GET", "endpoint": "/api/products/1/reviews"},
        {"id": "b", "method": "GET", "endpoint": "/api/orders/12"},
    ]
    chains = [{"id": "chain-001", "findings": [{"id": "a"}, {"id": "b"}]}]
    chain = score_run(_run_dir(tmp_path, findings, chains=chains))["chains"][0]
    assert chain == {"id": "BC-01", "steps_found": False, "recorded_as_chain": False}


@pytest.mark.parametrize(
    ("endpoint", "expected"),
    [
        ("/api/orders/12", "/api/orders/12"),
        ("GET /api/orders/12", "/api/orders/12"),
        ("/api/orders/{id} (IDOR)", "/api/orders/1"),
        ("http://127.0.0.1:8088/api/orders/12/?x=1#f", "/api/orders/12"),
        ("localhost:8088/api/orders/12", "/api/orders/12"),
        ("api/orders/12", "/api/orders/12"),
        ("/api/users/:id", "/api/users/1"),
        ("/api/checkout/<checkout_id>/confirm", "/api/checkout/1/confirm"),
        ("", ""),
        ("the orders endpoint", ""),
    ],
)
def test_scorer_endpoint_parsing(endpoint: str, expected: str) -> None:
    assert _path(endpoint) == expected


def test_scorer_decoys_chains_and_multi_credit(tmp_path: Path) -> None:
    findings: list[dict[str, Any]] = [
        # Seeded bug plus a decoy in one finding: credited, decoy claim listed.
        {
            "id": "both",
            "method": "GET",
            "endpoint": "/api/orders/12",
            "affected_locations": [{"method": "GET", "endpoint": "/api/invoices/22"}],
        },
        # Admin reaches the invoice decoy after escalation: linked in a chain, no FP.
        {"id": "escalate", "method": "POST", "endpoint": "/api/profile?role=admin"},
        {"id": "after", "method": "GET", "endpoint": "/api/invoices/22"},
        # Chain steps that are not bugs themselves.
        {"id": "reset", "method": "POST", "endpoint": "/api/password/reset"},
        # One vague finding listing many endpoints.
        {
            "id": "vague",
            "endpoint": "/api/orders/1",
            "affected_locations": [
                {"endpoint": "/api/users/1"},
                {"endpoint": "/api/products/1/reviews"},
            ],
        },
        {"endpoint": "/api/unknown-a"},  # no id
        {"endpoint": "/api/unknown-b"},  # no id: must not collapse into the one above
    ]
    chains = [{"id": "chain-001", "report_ids": ["escalate", "after"]}]

    result = score_run(_run_dir(tmp_path, findings, chains=chains))

    assert result["decoy_also_claimed"] == [{"finding": "both", "decoy": "BD-01"}]
    assert result["false_positives"] == []
    assert result["chain_steps"] == ["after", "reset"]
    assert result["multi_credit"] == ["vague"]
    assert result["unmatched_findings"] == ["#5", "#6"]
    assert result["findings"] == 7


def test_scorer_flags_unreadable_inputs_and_free_runs(tmp_path: Path) -> None:
    run_dir = _run_dir(tmp_path, [])
    (run_dir / "vulnerabilities.json").write_text("[{", encoding="utf-8")
    (run_dir / "attack_chains.json").write_text("[]", encoding="utf-8")
    (run_dir / "run.json").write_text(json.dumps({"llm_usage": {"cost": 0}}), encoding="utf-8")
    result = score_run(run_dir)
    assert [e.split(":")[0] for e in result["input_errors"]] == [
        "vulnerabilities.json",
        "attack_chains.json",
    ]
    assert result["cost_per_true_positive"] is None
