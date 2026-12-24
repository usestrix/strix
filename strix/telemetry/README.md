<!-- Modified for amberowl, © 2026 Jakob Kretz. Original: Strix, © 2025 OmniSecure Inc. (Apache-2.0) -->
# Telemetry

amberowl sends no usage data. The functions here are called at the start and the
end of a scan and on errors, but `_send` in `posthog.py` and `scarf.py` does
nothing. They are kept so that changes from the original project still merge.

`logging.py` writes the local log of a scan into its run folder.
