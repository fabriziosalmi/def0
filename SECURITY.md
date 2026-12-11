# Security policy

def0 is a security gate, so a way to get malicious content past it is a vulnerability: a bypass of a rule on the technique it describes, a CLEAN verdict where def0 should fail closed, content of a scanned file reaching an agent through def0's own output, or def0 executing anything it scans.

## Reporting

Report privately through GitHub: on this repository, open the Security tab and choose "Report a vulnerability". Do not open a public issue or pull request for a vulnerability.

Include the def0 version (`def0 --version`), the command, and the smallest input that shows the problem. A fixture in the form of `tests/fixtures/` is the most useful.

Gaps that SPEC.md already lists as known limits of a rule are not vulnerabilities, but a report that shows one of them being exploited in practice is welcome.

## Supported versions

Only the latest release is supported.
