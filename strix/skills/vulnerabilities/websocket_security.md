---
name: websocket-security
description: WebSocket testing for cross-site WebSocket hijacking, missing message-level authorization and injection through socket messages
---

# WebSocket Security

WebSockets (and Socket.IO, SignalR, GraphQL subscriptions, STOMP) carry the same actions and data as HTTP APIs but often skip the HTTP stack's checks: origin checks, per-message authorization, input validation and rate limits.

## Find them

- JavaScript: `new WebSocket(`, `io(`, `HubConnectionBuilder`, `graphql-ws`, `subscriptions-transport-ws`, `wss://` and `/socket.io/`, `/ws`, `/hub`, `/cable` paths.
- Proxy history: `101 Switching Protocols` responses and `Upgrade: websocket` requests. Drive the UI in the browser so its socket traffic goes through the proxy, then read the messages.
- None found → close the row as not applicable.

## Tests

1. **Cross-site WebSocket hijacking (CSWSH).** Repeat the handshake with `Origin: https://attacker.invalid` and the victim's cookies. If it is accepted and the socket returns user data or accepts actions, any website can act as the logged-in user. Cookie-only auth without an Origin check or a per-connection token is the root cause; `SameSite=Lax/Strict` cookies reduce it, so state the cookie attributes.
2. **Authentication.** Connect with no cookie or token, with an expired token and after logout. Check whether an open socket keeps working after logout or a password change.
3. **Message-level authorization.** Replay messages that carry IDs (room, channel, user, order) with another user's IDs, subscribe to other users' channels, and send admin-only message types from a normal account. Treat each message type like an API endpoint for IDOR and BFLA.
4. **Injection.** Message fields reach the same sinks as HTTP parameters: SQL/NoSQL, command, template and path inputs, and HTML rendered to other users (stored or broadcast XSS in chat and notifications). Use the matching vulnerability skill per sink.
5. **Abuse and logic.** Missing rate limits on actions (message flooding, OTP or coupon brute force over the socket), race conditions by sending messages in parallel, and oversized frames only if denial of service is in scope.

## Tooling

- `websocat` or a short Python `websockets` client in the sandbox for scripted replays; set `Origin`, `Cookie` and `Authorization` headers on the handshake.
- Socket.IO uses its own framing (`42["event",{...}]`) over polling or WebSocket; replay the HTTP polling transport through the proxy when the WebSocket transport is hard to script.

## Reporting

Show the handshake (Origin, cookies) and the message exchange that proves the issue, which user's data or actions are exposed, and the fix: validate `Origin` against an allowlist, authenticate the connection with a token not sent automatically, and authorize every message server-side.
