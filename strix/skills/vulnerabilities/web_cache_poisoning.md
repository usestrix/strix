---
name: web-cache-poisoning
description: Web cache poisoning and web cache deception through unkeyed inputs and path-confusion between cache and origin
---

# Web Cache Poisoning and Cache Deception

A cache in front of the app (CDN, reverse proxy, framework cache) stores responses under a cache key, usually method, host, path and some query parameters. Anything the origin uses that is not in the key can poison the stored copy for every later visitor (poisoning). Any path the cache treats as static while the origin serves private content can store one user's data for anyone to fetch (deception).

## Safety first

A poisoned entry is served to real users. Every test request carries a unique cache buster (`?cb=<random>` or a unique keyed header value) so only your own entry is affected, and you never poison the bare URL on a production host. For deception, use only your own test account's data.

## Recognise a cache

- Response headers: `Age`, `X-Cache: HIT|MISS`, `CF-Cache-Status`, `X-Served-By`, `Via`, `X-Varnish`, `Cache-Control: public, max-age`, `Vary`.
- Send the same request twice with the same buster: MISS then HIT (or a growing `Age`) proves caching.
- No sign of a shared cache on dynamic pages and no static-extension caching → record the row as not applicable and move on.

## Cache poisoning

1. Find unkeyed inputs that change the response: `X-Forwarded-Host`, `X-Forwarded-Scheme`/`X-Forwarded-Proto`, `X-Original-URL`/`X-Rewrite-URL`, `X-Host`, `Forwarded`, unusual cookies, and query parameters the cache drops (`utm_*`, a second `?` parameter, fat GET bodies). Send each candidate with a unique value and look for it reflected in the body, a redirect or a script/link URL.
2. Confirm it is unkeyed: request with the header and a buster, then the same buster without the header. If the second response still carries your value from cache, it is poisoned.
3. Impact: reflected value in a script `src`, link or redirect → stored XSS or redirect for all users of that key; `X-Forwarded-Scheme` redirect loops or a 4xx/5xx cached on a page → denial of service (report it, do not keep it cached); poisoned JS/CSS resources affect every page that loads them.
4. Normalisation gaps: case, encoded characters, path parameters (`;`), duplicate parameters and trailing dots that the cache keys differently from the origin.

## Cache deception

1. Pick a private, authenticated page (account, profile, API response with personal data).
2. Append a static-looking suffix the origin ignores but the cache stores: `/account/x.css`, `/account;.js`, `/account%2f..%2fstatic.css`, `/account/.css`, `/account?x.png` and delimiters such as `%23`, `%3f`, `;`, `!`.
3. Load it logged in, then load the same URL with no session (or another account). Your data in the second response, with a cache hit, proves deception.

## Reporting

Show the two exchanges (poisoning request, clean request served from cache) with their `X-Cache`/`Age` headers and the buster, state which users get the poisoned or leaked response, and record the cache key you inferred. Fix: key every input the origin uses or strip it at the edge; cache only by explicit content type and path rules; `Cache-Control: no-store, private` on authenticated responses.
