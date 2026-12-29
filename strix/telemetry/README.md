### Overview

Strix uses [PostHog](https://posthog.com) and [Scarf](https://scarf.sh) to understand feature usage and diagnose common errors. Usage telemetry is **enabled by default**. You can [opt out](#how-to-opt-out).

### Telemetry Policy

Strix generates a random session ID for each process. Both services receive the same ID, so events from that process can be grouped together. Strix does not save the ID to disk.

Strix checks for a local marker (`~/.strix/.seen`) to determine first-run status. It can create this empty file even when usage telemetry is disabled. The marker contains no session ID.

### What We Track

Each event includes the operating system, architecture, Python major and minor version, and Strix version. The table lists the events shared with both [PostHog](posthog.py) and [Scarf](scarf.py).

| Event | Additional data |
| --- | --- |
| `scan_started` | Model, authentication mode, scan mode and type, and flags for interactive use, custom instructions, and first run. |
| `finding_reported` | One event per reported finding with severity, weakness category (CWE), and a flag indicating whether a CVE is present. |
| `scan_ended` | Exit reason, authentication mode, duration, total findings, counts by severity, model usage, and loaded skills. |
| `error` | Failure category, phase, and class names for the exception and its cause, when available. |

Duration and model usage cover the current process. Usage includes request and token counts and cost. When available, Strix also sends per-provider usage and cache statistics. Strix lists each loaded built-in skill once and groups custom skills under `custom`.

**Viewer events go only to PostHog.** They record when someone opens the viewer (source and live status), clicks a call to action (action and location), goes through email verification or report delivery (step and purpose), submits feedback, or steers an agent. These events omit email addresses, feedback text, and steering instructions.

### What We **Never** Collect

The usage events above exclude usernames, scan targets, file paths, URLs, domains, source code, finding descriptions, model prompts and responses, exception messages, and stack traces.

### How to Opt Out

Set this environment variable before starting Strix to disable usage events for both services.

```bash
export STRIX_TELEMETRY=0
```

The setting applies to usage telemetry. Requests to a model provider and actions such as emailing a report are separate.
