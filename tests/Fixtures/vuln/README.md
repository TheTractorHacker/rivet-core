# Vulnerability scanning fixtures

Hand-written records in the OSV schema (https://ossf.github.io/osv-schema/) and the CISA KEV catalogue shape. They are modelled on real advisories (OpenSSH
regreSSHion CVE-2024-6387, glibc Looney Tunables CVE-2023-4911, curl SOCKS5 CVE-2023-38545, 7-Zip CVE-2023-31102) but are NOT captures of the live feeds: ids, fixed
versions and severities are chosen to exercise the matcher, not to be authoritative. No test reads a live feed: a recording fetcher serves these files and fails
the test on any URL it was not told about.

- `version-vectors.json`: ordered chains and equal groups per version scheme (dpkg, rpm, apk, semver, windows). Every pair in a chain is asserted both ways, so a
  chain of n versions is n*(n-1)/2 comparisons. Only orderings known from the reference implementations (dpkg `--compare-versions`, `rpmvercmp`, `apk version -t`, the SemVer 2.0
  specification) are listed; a case that was not certain is not here.
- `debian12.json`, `ubuntu2204.json`, `rocky9.json`: OSV records per ecosystem. `windows-cpe.json`: a CPE-style record (ecosystem `CPE`). `kev.json`: the KEV catalogue.
