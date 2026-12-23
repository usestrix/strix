# ADR-0027: The window keeps what is typed on its start page in QML

**Date**: 2026-12-23
**Status**: superseded by [ADR-0028](0028-no-native-window-for-now.md)
**Deciders**: fork maintainer

## Context

The start page of the native window has many fields, among them an API key. The scan process already checks and starts everything (`setup.check`, `setup.launch`, ADR-0026). What is left is where the window keeps the values until they are sent, and how a key stays with the provider it was typed for.

## Decision

The fields in QML hold the only copy. Python passes a command on as it is (`Bridge.request`, only `setup.*` and `folder.*`) and gives its answer back (`answered`). The key is read when a test or a model list is asked for, and its field is emptied once that key has passed the test. The start check learns only that a key was typed. Page and window keep the provider fixed in front of the model name; choosing another one empties key and address.

## Alternatives Considered

### Alternative 1: A model of the form in Python
- **Pros**: plain Python tests.
- **Cons**: a property, signal and setter for every field; updates that move the cursor while someone types; a second copy of the key.
- **Why not**: more code for the same behaviour. The tests drive the real window instead.

### Alternative 2: Let the provider be edited as part of the model name
- **Pros**: one plain field.
- **Cons**: a typed key can end up with another provider when the start of the name changes.
- **Why not**: the buttons already name the usual providers, and "Other" takes any name.

## Consequences

### Positive
- News from the scan never touch what is being typed.
- The key is gone with the page.

### Negative
- The logic of the form exists twice, in TypeScript and in QML. `tests/test_app_parity.py` compares commands, fields and texts; the behaviour is tested in `tests/test_app_start.py`.

### Risks
- Python and JavaScript cannot overwrite a string in memory. The window drops its references, no more.
