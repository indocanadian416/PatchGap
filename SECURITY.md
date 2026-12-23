# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub's private vulnerability reporting:

1. Go to the repository's [Security tab](https://github.com/indocanadian416/PatchGap/security).
2. Choose **Report a vulnerability** ([direct link](https://github.com/indocanadian416/PatchGap/security/advisories/new)).
3. Describe the problem, how to reproduce it, and its impact.

Do not open a public issue or pull request for a security problem. You will get an acknowledgement as soon as the maintainer sees the report, and the fix and a credit (if you want one) are published together.

## In scope

- Script injection or HTML injection on the site, for example feed text that runs as code instead of showing as text.
- Weaknesses in the Content Security Policy or anything that loads outside scripts, trackers or cookies.
- Problems in the workflows: secrets that could leak, permissions broader than needed, untrusted code running with write access, or a pull request from a fork that could deploy.
- A way to make the collector publish false data, for example by feeding it a malformed response that passes validation.
- Anything in this repository that exposes personal information.

## Out of scope

- Vulnerabilities in the CVEs that PatchGap lists. Report those to the vendor.
- Wrong or late data from a source feed. Use the [Data mistake](https://github.com/indocanadian416/PatchGap/issues/new?template=data-mistake.yml) form instead.
- GitHub Pages or GitHub Actions platform issues, which belong to GitHub.
- Automated scanner output without a demonstrated impact.

## Supported versions

Only the current `main` branch and the live site are supported.
