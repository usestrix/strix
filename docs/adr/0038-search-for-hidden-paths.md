# ADR-0038: The fixed checks search for hidden paths

**Date**: 2026-12-24
**Status**: accepted
**Deciders**: fork maintainer

## Context

Backups, admin pages and monitoring endpoints are often found only by asking for them. Agents did this with different tools, lists and speeds, or not at all. A word list search is also easy to misread: many sites answer every address with 200, and a firewall can start to answer "not found" to everything, which looks like a clean result.

## Decision

The checks of ADR-0029 ask every web origin for names from SecLists, which is already in the sandbox image, with ffuf.

- **Depth.** `standard` uses the lists `quickhits` and `common` (about 7,000 names), `deep` adds the small raft lists (about 35,000 together). `quick` does not search. If the target address names a folder, the short lists are also asked there.
- **Nothing is changed on purpose.** Only `GET` without a login. Names that contain `logout`, `delete`, `cron` and the like are left out, and the result says how many.
- **A hit has to differ.** Made-up names of several shapes show how the site answers what does not exist. The same status, type and redirect with the length to expect for the name is a miss. A rule for one shape, such as dotfiles, only counts for names of that shape. Many equal answers become one line, and a rule for a prefix keeps only its shortest path.
- **Two controls after every 200 names.** A made-up name and the start page must answer as before. If not, or with status 429, the part does not count. It is tried once more, slower, then the search stops.
- **Last.** It runs after all other checks, at no more than ten requests per second and half of the rate limit, within a time shared by all origins. Not outside `--hard-scope`, and not with an upstream proxy. It goes past the proxy of the sandbox, because it would bury the recorded traffic of the agents there.
- **Honest when cut short.** The result says how many names were asked and how many got no answer. Either makes it incomplete. A stopped scan keeps what was found, and a resumed one goes on from there.
- **No finding.** An agent gets the most useful paths first and the file with all of them. Its own row for content discovery then asks for what the check does not do: crawling, found folders, pages behind the login.
- **Comparison.** A re-test asks for the open pages of the earlier scan first. One that is not there any more or is refused is `gone`. A page is `new` only if the earlier scan asked for all of the same names.

## Alternatives Considered

### Alternative 1: ffuf judges the answers itself (`-ac`)
- **Pros**: less code.
- **Cons**: it does not say why a name was dropped, and it does not notice a block that says "not found".
- **Why not**: the result could look clean without being it.

### Alternative 2: dirsearch
- **Pros**: own list, recursion.
- **Cons**: the list changes with the version of the tool, and answers it filters are not reported.
- **Why not**: two scans have to be comparable.

### Alternative 3: Leave it to the agents
- **Pros**: they can choose lists that fit the target.
- **Cons**: costs model calls, and whether it happens differs from scan to scan.
- **Why not**: the common names need no decision. The targeted part stays with the agents.

## Consequences

### Positive
- Every standard and deep scan asks for the same names, without model costs.

### Negative
- A deep search can take more than an hour. A scan that ends earlier has only a part of it.
- Nothing is searched below found folders or behind a login.
- With `--rate-limit` the time may not be enough for the whole list.

### Risks
- A target may block the sender, which also affects the agents. `--checks classic` leaves the checks out.
- A `GET` can change something on a badly built site, whatever it is called.
