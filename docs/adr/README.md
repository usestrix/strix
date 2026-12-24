# Architecture Decision Records

Decisions that are hard to reverse, with the context, the alternatives that were rejected and the trade-offs. Records marked "recorded" later than their date were written down after the change landed; the date is when the decision took effect.

New records use [template.md](template.md) and the next free number. A record that is replaced stays here with status `superseded by ADR-NNNN`.

| ADR | Title | Status | Date |
|-----|-------|--------|------|
| [0001](0001-fork-sandbox-image-extends-upstream.md) | The fork sandbox image extends the upstream image | accepted | 2026-12-16 |
| [0002](0002-secrets-never-reach-the-model.md) | Secrets never reach the model | accepted | 2026-12-15 |
| [0003](0003-engagement-data-stays-local-by-default.md) | Engagement data stays away from third parties by default | accepted | 2026-12-16 |
| [0004](0004-hard-scope-is-opt-in-and-enforced-at-two-layers.md) | Hard scope is opt-in and enforced in tools and at the network | accepted | 2026-12-16 |
| [0005](0005-machine-checked-evidence-never-blocks-a-report.md) | Machine-checked evidence adds proof but never blocks a report | accepted | 2026-12-17 |
| [0006](0006-engagement-brief-verbatim-in-every-agent.md) | Every agent reads the user's instructions verbatim | accepted | 2026-12-17 |
| [0007](0007-target-facts-are-evidence-backed-and-pulled.md) | Target facts are evidence-backed and read only on request | accepted | 2026-12-17 |
| [0008](0008-provided-accounts-protected-by-prompt-rule.md) | Provided test accounts are protected by a prompt rule | accepted | 2026-12-18 |
| [0009](0009-measure-changes-with-an-interleaved-bench.md) | Measure scan changes with an interleaved A/B bench | accepted | 2026-12-14 |
| [0010](0010-sandbox-image-pinned-by-digest.md) | The default sandbox image is pinned by digest | superseded by 0031 | 2026-12-21 |
| [0011](0011-fork-releases-tagged-fork-v.md) | Fork versions are published as `fork-v` releases | accepted; tag name superseded by 0045 | 2026-12-21 |
| [0012](0012-fork-named-amberowl.md) | The fork is named amberowl, internal names stay Strix | accepted | 2026-12-21 |
| [0013](0013-local-web-gui-shares-the-tui-session.md) | The local web GUI shares the TUI's scan session | accepted | 2026-12-22 |
| [0014](0014-model-connection-tried-in-a-child-process.md) | Model connections are tried in a child process and adopted once | accepted | 2026-12-22 |
| [0015](0015-operator-notes-live-outside-the-run-folder.md) | Operator notes live outside the run folder and reports download through a ticket | accepted | 2026-12-22 |
| [0016](0016-aws-sign-in-uses-pkce.md) | AWS SSO sign-in uses the authorization code flow with PKCE | accepted | 2026-12-22 |
| [0017](0017-start-page-accounts-are-saved-as-auth-profiles.md) | Start page accounts are saved as an auth profile outside the run folder | accepted | 2026-12-22 |
| [0018](0018-each-following-scan-runs-in-a-fresh-process.md) | Each following scan runs in a fresh process | accepted | 2026-12-22 |
| [0019](0019-scans-are-stored-in-amberowl-runs.md) | Scans are stored in amberowl_runs | accepted | 2026-12-22 |
| [0020](0020-no-strix-name-and-no-strix-servers.md) | No Strix name in the interface and no connection to Strix servers | accepted | 2026-12-22 |
| [0021](0021-only-own-scans-continue-in-the-gui.md) | The web GUI continues only scans that amberowl started here, with unchanged settings | accepted | 2026-12-22 |
| [0022](0022-one-process-per-scan-by-file-lock.md) | One process per scan through an operating system file lock | accepted | 2026-12-22 |
| [0023](0023-installed-package-named-amberowl.md) | The installed package is named amberowl (supersedes the package-name part of ADR-0012) | accepted | 2026-12-22 |
| [0024](0024-start-page-changes-the-working-folder.md) | The start page changes the working folder of the idle process instead of restarting it | accepted | 2026-12-22 |
| [0025](0025-native-window-with-qt-quick.md) | The app is a native window with Qt Quick, in a process of its own | superseded by 0028 | 2026-12-23 |
| [0026](0026-page-and-app-share-texts-and-checks.md) | Page and app share texts and checks, a test finds what one of them lacks | accepted, app part superseded by 0028 | 2026-12-23 |
| [0027](0027-start-page-state-stays-in-qml.md) | The window keeps what is typed on its start page in QML | superseded by 0028 | 2026-12-23 |
| [0028](0028-no-native-window-for-now.md) | No native window for now, the web GUI is the only graphical interface | accepted | 2026-12-23 |
| [0029](0029-fixed-checks-run-without-a-model.md) | Standard checks run as code beside the agents | accepted | 2026-12-23 |
| [0030](0030-a-re-test-compares-the-fixed-checks.md) | A re-test repeats the fixed checks and compares them problem by problem | accepted | 2026-12-23 |
| [0031](0031-sandbox-image-built-on-the-users-computer.md) | The default sandbox image is built on the user's computer | accepted | 2026-12-23 |
| [0032](0032-fixed-rule-sets-for-the-standard-checks.md) | The fixed checks use rule sets with a fixed state | accepted | 2026-12-23 |
| [0033](0033-replace-caido-with-mitmproxy.md) | Caido is replaced by mitmproxy, in steps | accepted; its choice of mitmproxy superseded by 0039; Caido removed by 0040 | 2026-12-23 |
| [0034](0034-own-search-language-for-traffic.md) | Traffic is searched with amberowl's own filter language | accepted | 2026-12-23 |
| [0035](0035-a-port-scan-as-a-fixed-check.md) | The fixed checks scan the ports of the hosts the user named | accepted; its choice of nmap superseded by 0043 | 2026-12-23 |
| [0036](0036-mitmproxy-records-the-traffic.md) | mitmproxy records the traffic | superseded by 0039 | 2026-12-23 |
| [0037](0037-source-code-in-the-fixed-checks.md) | trivy and gitleaks are fixed checks for source code | accepted | 2026-12-24 |
| [0038](0038-search-for-hidden-paths.md) | The fixed checks search for hidden paths | accepted | 2026-12-24 |
| [0039](0039-own-proxy-in-go.md) | The recording proxy is amberowl's own, written in Go | accepted | 2026-12-24 |
| [0040](0040-caido-removed.md) | Caido is removed | accepted; its one process per call superseded by 0044 | 2026-12-24 |
| [0041](0041-licence-rules-for-a-published-image.md) | Licence rules for a published sandbox image | accepted | 2026-12-23 |
| [0042](0042-the-version-file-can-be-renamed.md) | The version moves to a file of its own name | accepted | 2026-12-24 |
| [0043](0043-own-port-scan.md) | The port scan is amberowl's own | accepted | 2026-12-24 |
| [0044](0044-open-channel-and-search-index.md) | Calls go over an open channel, and a search index narrows the searches | accepted | 2026-12-24 |
| [0045](0045-releases-tagged-amberowl-v.md) | Releases are tagged `amberowl-v` | accepted | 2026-12-24 |
| [0046](0046-proxy-moves-to-its-own-repository.md) | The proxy moves to its own repository, named owlpellet, in steps | accepted | 2026-12-24 |
| [0047](0047-own-base-image.md) | amberowl gets its own base image, used only once an image is published | proposed | 2026-12-24 |
| [0048](0048-the-depth-is-a-preset.md) | The scan depth is a preset for the checks, and each value can be changed | accepted | 2026-12-24 |
| [0049](0049-only-the-origin-of-strix-is-named.md) | The documents are amberowl's own and name Strix only as the origin | accepted | 2026-12-24 |
