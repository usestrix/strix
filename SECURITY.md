# Security Policy

This policy covers [amberowl](README.md). Problems that also exist in the original project, [Strix](https://github.com/usestrix/strix), should be reported there as well.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private form instead: [report a vulnerability](https://github.com/jakobkretz/amberowl/security/advisories/new). Only you and the maintainer can read it.

Helpful details:

- the version (`amberowl --version`) and the operating system
- what an attacker needs, and what they gain
- the steps that show the problem

Please leave out real credentials and data of systems you tested.

## Supported versions

Only the latest release gets fixes. `amberowl --update` installs it.

## What counts

Examples of problems worth a report:

- a scan reaches systems outside its scope in spite of the scope rules
- credentials from the secret vault reach the model, a log or a report
- a tested system runs code outside the sandbox container
- another local user or a website gets access to the local web GUI

Vulnerabilities that amberowl finds in other software belong to the maintainers of that software.
