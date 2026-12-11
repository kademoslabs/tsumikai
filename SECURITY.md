# Security policy

## Supported versions

tsumikai is pre-1.0. Security fixes are made on the latest release only.

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Reporting a vulnerability

Report privately through GitHub: open the repository's **Security** tab and choose
**Report a vulnerability**. Do not open a public issue.

Please include:

- the tsumikai version (`tsumikai --version`) or commit
- the smallest synthetic repository or change that shows the problem
- the command you ran and the result you got
- the result you expected, and why the difference matters

Use synthetic names and data. Do not send credentials, private source code or customer data.

## What counts as a vulnerability here

tsumikai is a gate, so the reports that matter most are ways to pass it wrongly:

- a change under review that can influence its own decision, for example by altering the model, policy,
  exceptions or baseline that judge it
- test evidence credited to a control, route or revision it does not belong to
- a failed or missing verification that is reported as green
- code execution, file disclosure or unsafe parsing triggered by the contents of a repository under review

A framework pattern tsumikai does not recognise, or a confusing amber result, is not a vulnerability:
please use the public issue forms for those.
