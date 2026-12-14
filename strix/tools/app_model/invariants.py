"""Business-logic invariants and the test hypotheses they imply: pure, no I/O.

Logic bugs are not found by payload lists. They are found by knowing what
must hold in *this* application ("the total is computed by the server",
"confirm only after pay", "a coupon works once") and then attacking each rule
in the handful of ways such rules usually break. Scanners cannot know the
rules; agents can, but they test them unevenly and forget half the angles.

So an agent records a rule as a typed invariant, and this module expands it,
deterministically, into concrete hypotheses. Each hypothesis becomes a
``needs_follow_up`` coverage row, which the scan must close as reported,
ruled out or not applicable before it can call the surface done.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace

from strix.core.ablation import disabled_tools


@dataclass(frozen=True)
class Hypothesis:
    key: str
    title: str
    how: str


@dataclass(frozen=True)
class InvariantKind:
    name: str
    meaning: str
    hypotheses: tuple[Hypothesis, ...]


_KINDS: tuple[InvariantKind, ...] = (
    InvariantKind(
        "ownership",
        "objects (orders, files, messages, tenants) are only visible to and changeable by "
        "their owner",
        (
            Hypothesis(
                "read_as_other",
                "read another user's object",
                "replay the owner's request as a second user (diff_replay) and with a "
                "foreign id in the path, query and body",
            ),
            Hypothesis(
                "write_as_other",
                "change or delete another user's object",
                "send the update/delete with another user's object id; on a test object "
                "you created as the victim",
            ),
            Hypothesis(
                "list_leak",
                "list, search or export returns other users' objects",
                "call list/search/export endpoints with filters, paging and ids that "
                "belong to someone else",
            ),
            Hypothesis(
                "indirect_reference",
                "a child object or batch call bypasses the parent's ownership check",
                "reach the object through nested routes, batch/bulk endpoints, GraphQL "
                "aliases or attachments",
            ),
            Hypothesis(
                "revoked_access",
                "access survives revocation",
                "remove a share, a team membership or a tenant user, then replay their earlier "
                "requests; also try soft-deleted objects",
            ),
        ),
    ),
    InvariantKind(
        "role_gate",
        "an action is reserved for a role (admin, staff, owner, paid plan)",
        (
            Hypothesis(
                "lower_role",
                "a lower role performs the action",
                "replay the privileged request with a lower role's session (diff_replay "
                "with include_unsafe_methods for writes)",
            ),
            Hypothesis(
                "no_session",
                "the action works without logging in",
                "replay it as anonymous",
            ),
            Hypothesis(
                "alternate_route",
                "another route to the same action skips the check",
                "try other HTTP methods, method-override headers, API versions, trailing "
                "slashes and the internal or mobile path for the same function",
            ),
            Hypothesis(
                "self_promotion",
                "a user grants themselves the role",
                "send role/plan/permission fields on profile update and registration",
            ),
        ),
    ),
    InvariantKind(
        "server_side_value",
        "a value is decided by the server, never by the client (price, total, discount, "
        "role, owner, status)",
        (
            Hypothesis(
                "tamper",
                "the client sets the value",
                "send the field with your own value in the body, query and headers, even "
                "where the UI never sends it",
            ),
            Hypothesis(
                "boundary_values",
                "negative, zero, huge or fractional values are accepted",
                "try -1, 0, 0.001, 1e9, MAX_INT+1 and a string or array instead of a number",
            ),
            Hypothesis(
                "mass_assignment",
                "create or update accepts fields it should not",
                "add owner_id, role, is_admin, price, status, verified to create and "
                "update bodies and check what sticks",
            ),
            Hypothesis(
                "duplicate_parameter",
                "the value is checked in one copy and used from another",
                "send the parameter twice (query, body, JSON duplicate key, query plus "
                "body) with a harmless first value and the real one last",
            ),
        ),
    ),
    InvariantKind(
        "step_order",
        "steps of a flow must happen in order (cart -> pay -> confirm, request -> verify)",
        (),  # generated per step, see _step_order_hypotheses
    ),
    InvariantKind(
        "single_use",
        "something works at most once (coupon, gift card, invite, vote, one-time code)",
        (
            Hypothesis(
                "repeat",
                "it works a second time",
                "use it twice in a row, also after logout/login and from another account",
            ),
            Hypothesis(
                "race",
                "parallel use beats the check",
                "send 10-20 identical requests at the same moment (one connection each, "
                "or HTTP/2 single-packet) and count the successes",
            ),
            Hypothesis(
                "variants",
                "a variant of the same code is a new code",
                "change case, add spaces, URL-encode, use Unicode look-alikes",
            ),
            Hypothesis(
                "reuse_after_undo",
                "cancelling or refunding gives it back while keeping the benefit",
                "use it, cancel or refund the purchase, use it again",
            ),
        ),
    ),
    InvariantKind(
        "conservation",
        "a quantity is never created from nothing (balance, stock, points, credits)",
        (
            Hypothesis(
                "negative_amount",
                "a negative amount reverses the direction",
                "transfer, withdraw or order with negative and zero amounts",
            ),
            Hypothesis(
                "overdraw",
                "more than the available amount is accepted",
                "spend more than the balance or stock, in one request and split over many",
            ),
            Hypothesis(
                "race",
                "parallel requests spend the same amount twice",
                "send several transfers or purchases at the same moment and compare the "
                "final balance with what was spent",
            ),
            Hypothesis(
                "rounding",
                "rounding or currency conversion creates value",
                "use many tiny amounts, odd decimals and currency round trips",
            ),
            Hypothesis(
                "refund_exceeds_payment",
                "a refund returns more than was paid",
                "refund twice, refund more than the charge, refund after a partial refund, and "
                "refund a discounted order at full price",
            ),
            Hypothesis(
                "stacking",
                "discounts or credits stack beyond the limit",
                "apply several coupons, credits or promotions together and in parallel",
            ),
        ),
    ),
    InvariantKind(
        "unique_identity",
        "an identifier names exactly one account (username, email, phone, tenant slug)",
        (
            Hypothesis(
                "case_and_whitespace",
                "case or whitespace variants are a second account or log into the first",
                "register and log in with Admin, ADMIN, ' admin', 'admin ' and a trailing dot",
            ),
            Hypothesis(
                "unicode_normalization",
                "Unicode variants collide after normalization",
                "use fullwidth letters, ligatures, combining marks and look-alikes; check "
                "whether registration, login and password reset normalize differently",
            ),
            Hypothesis(
                "email_aliases",
                "email aliases map to an existing account",
                "use plus-addressing, dots in Gmail addresses, uppercase domains and IDN domains",
            ),
            Hypothesis(
                "takeover_via_duplicate",
                "registering a colliding identifier changes the existing account",
                "after a collision, check whether the original account's password, email "
                "or data changed",
            ),
            Hypothesis(
                "pre_account_takeover",
                "an account created for someone else's identifier is later theirs",
                "register the victim's email before they sign up (or sign in with SSO) and check "
                "whether your session survives the merge",
            ),
            Hypothesis(
                "unverified_change",
                "the identifier changes without verification",
                "change email or phone to one you do not control and check whether login or reset "
                "now targets it",
            ),
        ),
    ),
    InvariantKind(
        "token_binding",
        "a secret token (reset, invite, verification, magic link) belongs to one user, "
        "works once and never leaves the channel it was sent to",
        (
            Hypothesis(
                "exposed_in_api",
                "the token appears in an API response",
                "after requesting it, search every response (profile, user lists, debug "
                "fields, error messages) for the token or its hash",
            ),
            Hypothesis(
                "cross_account",
                "a token works for another account",
                "use your own token with another user's id or email in the same request",
            ),
            Hypothesis(
                "reuse_and_expiry",
                "the token works twice or after it should have expired",
                "use it again, and after requesting a newer one",
            ),
            Hypothesis(
                "predictable",
                "tokens are guessable",
                "request several and compare length, alphabet, timestamps and sequence",
            ),
            Hypothesis(
                "poisoned_link",
                "the link carrying the token points to an attacker host",
                "request a reset or invite with a changed Host, X-Forwarded-Host or Origin header "
                "and inspect the link",
            ),
            Hypothesis(
                "survives_password_change",
                "the token or session survives a password change",
                "request a token, change the password, then use the old token and old sessions",
            ),
        ),
    ),
    InvariantKind(
        "session_lifecycle",
        "a session ends when it should (logout, password change, role change, account disabled) "
        "and its claims come from the server",
        (
            Hypothesis(
                "after_logout",
                "the session works after logout",
                "log out, then replay an authenticated request with the old cookie or token",
            ),
            Hypothesis(
                "after_change",
                "old sessions survive a password, role or email change",
                "keep a second session open, change the password or lower the role, then use it",
            ),
            Hypothesis(
                "client_claims",
                "the server trusts claims the client can edit",
                "edit role, user id or tenant in JWT claims, cookies or local storage; try "
                "alg=none and a key-confusion signature",
            ),
            Hypothesis(
                "fixation",
                "a session id set before login stays valid after it",
                "set a session cookie, log in, and check whether the same id is now authenticated",
            ),
        ),
    ),
    InvariantKind(
        "rate_limit",
        "guessable secrets are protected by attempt limits (login, OTP, reset code, coupon codes)",
        (
            Hypothesis(
                "no_limit",
                "there is no attempt limit",
                "send 50-100 wrong attempts and check whether the right one still succeeds",
            ),
            Hypothesis(
                "per_ip_only",
                "the limit is per client address and can be reset",
                "rotate X-Forwarded-For, X-Real-IP and similar headers, or spread over sessions",
            ),
            Hypothesis(
                "variant_bypass",
                "variants of the same account or code reset the counter",
                "change case, add whitespace, use another parameter location or a batch/GraphQL "
                "alias request with many attempts at once",
            ),
            Hypothesis(
                "parallel_burst",
                "parallel attempts all count as the first one",
                "send many attempts at the same moment and count how many are evaluated",
            ),
        ),
    ),
)

KINDS: dict[str, InvariantKind] = {kind.name: kind for kind in _KINDS}
MAX_HYPOTHESES = 12
MIN_FLOW_STEPS = 2
_REORDER_MIN_STEPS = 3


def _digest(*parts: str) -> str:
    return hashlib.sha1("\x1f".join(parts).encode(), usedforsecurity=False).hexdigest()[:8]


def _step_order_hypotheses(steps: list[str]) -> list[Hypothesis]:
    """Fixed tests first, then one skip per step until the cap.

    Keys depend on the steps they name, so recording the flow again with other
    steps opens new rows instead of reusing rows that describe old steps.
    """
    if len(steps) < MIN_FLOW_STEPS:
        return []
    fixed = [
        Hypothesis(
            f"replay_last:{_digest(steps[-1])}",
            f"'{steps[-1]}' can be repeated",
            f"call '{steps[-1]}' twice, and in parallel, for one completed flow",
        ),
        Hypothesis(
            f"swap_between_steps:{_digest(*steps)}",
            "an object or amount changed between steps is not re-checked",
            "after an early step, change the cart, amount, item or account id before the last step",
        ),
    ]
    if len(steps) >= _REORDER_MIN_STEPS:
        fixed.append(
            Hypothesis(
                f"reorder:{_digest(steps[-2], steps[-1])}",
                "steps work in a different order",
                f"call '{steps[-1]}' before '{steps[-2]}', then finish the flow",
            )
        )
    # Skipping the step right before the end (pay before confirm) matters most.
    skips = [
        Hypothesis(
            f"skip:{_digest(steps[index - 1], steps[index])}",
            f"'{steps[index]}' works without '{steps[index - 1]}'",
            f"start the flow, skip '{steps[index - 1]}' and call '{steps[index]}' "
            "directly with the ids from the earlier steps",
        )
        for index in range(len(steps) - 1, 0, -1)
    ]
    return fixed + skips


# Hypothesis wording that names a tool, and the same advice without it, for
# runs where that tool is switched off (strix/core/ablation.py).
_TOOL_FREE_HOW: dict[str, tuple[str, str]] = {
    "read_as_other": (
        "diff_replay",
        "replay the owner's request through the proxy with a second user's session, and "
        "with a foreign id in the path, query and body",
    ),
    "lower_role": (
        "diff_replay",
        "replay the privileged request through the proxy with a lower role's session",
    ),
}


def _without_disabled_tools(hypothesis: Hypothesis, off: frozenset[str]) -> Hypothesis:
    tool, how = _TOOL_FREE_HOW.get(hypothesis.key, ("", ""))
    return replace(hypothesis, how=how) if tool in off else hypothesis


def expand(kind: str, steps: list[str]) -> tuple[list[Hypothesis], int]:
    """The test hypotheses for one invariant, and how many were cut by the cap."""
    every = _step_order_hypotheses(steps) if kind == "step_order" else list(KINDS[kind].hypotheses)
    off = disabled_tools()
    if off:
        every = [_without_disabled_tools(h, off) for h in every]
    return every[:MAX_HYPOTHESES], max(0, len(every) - MAX_HYPOTHESES)


def kinds_help() -> str:
    """One line per kind, for tool errors and docs."""
    return "; ".join(f"{kind.name}: {kind.meaning}" for kind in _KINDS)
