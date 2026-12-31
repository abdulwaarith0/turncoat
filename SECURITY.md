# Security policy

turncoat reads code that may be hostile, so a bug in how it reads that code can matter as much
as a bug in what it reports.

## Reporting a vulnerability

Report privately through GitHub:
[Report a vulnerability](https://github.com/abdulwaarith0/turncoat/security/advisories/new)
(the repository's Security tab). Please don't open a public issue for these.

Include the turncoat version (`turncoat --version`), the platform, the command you ran, and
what happened. If the input is a real malicious package, give its name and version, or a
download link and hash, rather than attaching it. A small inert reproduction, with `.invalid`
hosts, is the most useful.

Reports are read and answered on a best-effort basis. Fixes go into the next release, and the
advisory is published once a release with the fix is out.

## What counts

Report these privately:

- turncoat running, loading or evaluating any part of the code it analyzes;
- writing outside its cache or temporary folder while reading an archive (path traversal,
  links, unsafe names), or leaving extracted files behind;
- a crafted package or archive that crashes turncoat, makes it hang, or makes it use memory or
  disk without bound;
- a way to make the GitHub Action leak its token or run code from the pull request;
- a general way to hide new behavior from turncoat that hasn't been used in a published attack.

A missed finding on malware that is already public (a package already removed from its registry
or listed in a public dataset) can go in a normal issue.

## Supported versions

Only the latest release gets security fixes.
