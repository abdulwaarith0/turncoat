# turncoat evaluation: PyPI compromised packages

Dataset: DataDog/malicious-software-packages-dataset, `samples/pypi/compromised_lib`
(hijacked releases of real projects). Each sample is diffed against the release a user
would upgrade from: the previous stable release on PyPI that the dataset doesn't list as
malicious, using the same kind of file (wheel or sdist) as the sample. Samples are
extracted copies, not the files PyPI served: the harness finds the distribution inside
each, undoes paths the collection doubled (`a/b.py/a/b.py`), and gives the few that
lost their metadata a synthetic one with the name and version. A sample counts as
detected when turncoat reports a finding at or above the threshold.

## Summary

- samples: 29
- analyzed: 28
- skipped: 1
- **detected at HIGH or above: 28/28 (100.0%)**
- detected at MEDIUM or above: 28/28 (100.0%)

Skipped, by reason:

- 1: PyPI HTTP 404

## Every sample

| Package | Version | Baseline | File | Max | Top findings |
|---|---|---|---|---|---|
| `ultralytics` | 8.3.41 | 8.3.40 | wheel (undoubled 238 paths) | high | high behavior.added.exec.dropped |
| `ultralytics` | 8.3.42 | 8.3.40 | wheel (undoubled 238 paths) | high | high behavior.added.exec.dropped |
| `ultralytics` | 8.3.45 | 8.3.44 | wheel (undoubled 238 paths) | high | high behavior.added.exec.download; high behavior.added.exec.process; high behavior.added.net.host |
| `ultralytics` | 8.3.46 | 8.3.44 | wheel (undoubled 238 paths) | high | high behavior.added.exec.download; high behavior.added.exec.process |
| `num2words` | 0.5.15 | 0.5.14 | wheel (undoubled 69 paths) | high | high file.executable.disguised |
| `num2words` | 0.5.16 | 0.5.14 | wheel (undoubled 69 paths) | high | high file.executable.disguised |
| `litellm` | 1.82.7 | 1.82.6 | sdist | high | high behavior.added.exec.process |
| `litellm` | 1.82.8 | 1.82.6 | wheel | critical | critical behavior.added.exec.process; high pypi.pth.added; high behavior.added.exec.process |
| `telnyx` | 4.87.1 | 4.87.0 | wheel | high | high behavior.added.exec.process; high behavior.added.exec.dropped; medium behavior.added.exec.process |
| `telnyx` | 4.87.2 | 4.87.0 | wheel | high | high behavior.added.exec.process; high behavior.added.exec.dropped; high behavior.added.net.outbound |
| `xinference` | 2.6.0 | 2.5.0 | wheel | high | high behavior.added.exec.process |
| `xinference` | 2.6.1 | 2.5.0 | wheel (synthetic METADATA (sample had none)) | high | high behavior.added.code.dynamic; high behavior.added.code.obfuscated |
| `xinference` | 2.6.2 | 2.5.0 | wheel (synthetic METADATA (sample had none)) | high | high behavior.added.exec.process |
| `elementary-data` | 0.23.3 | 0.23.2 | wheel | critical | critical behavior.added.code.dynamic; critical behavior.added.code.obfuscated; high pypi.pth.added |
| `lightning` | 2.6.2 | 2.6.1 | wheel | high | high behavior.added.code.obfuscated; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `lightning` | 2.6.3 | 2.6.1 | wheel | high | high behavior.added.code.obfuscated; medium behavior.added.code.dynamic; medium behavior.added.net.outbound |
| `guardrails-ai` | 0.10.1 | 0.10.0 | wheel | high | high behavior.added.net.outbound; high behavior.added.exec.process; high behavior.added.exec.dropped |
| `mistralai` | 2.4.6 | 2.4.5 | wheel | high | high behavior.added.exec.download; high behavior.added.exec.process; high behavior.added.exec.process |
| `durabletask` | 1.4.1 | 1.4.0 | wheel | high | high behavior.added.net.outbound; high behavior.added.exec.process; high behavior.added.exec.dropped |
| `durabletask` | 1.4.2 | 1.4.0 | wheel | high | high behavior.added.net.outbound; high behavior.added.exec.process; high behavior.added.exec.dropped |
| `durabletask` | 1.4.3 | 1.4.0 | wheel | high | high behavior.added.net.outbound; high behavior.added.exec.process; high behavior.added.exec.dropped |
| `mflux-streamlit` | 0.0.3 | 0.0.2 | wheel | high | high pypi.pth.added; high behavior.added.net.host; medium behavior.added.code.dynamic |
| `mflux-streamlit` | 0.0.4 | 0.0.2 | wheel | high | high pypi.pth.added; high behavior.added.net.host; medium behavior.added.code.dynamic |
| `nhmpy` | 2.4.7 | - | - | skipped | PyPI HTTP 404 |
| `embiggen` | 0.11.97 | 0.11.96 | wheel | high | high pypi.pth.added; high behavior.added.net.host; medium behavior.added.code.dynamic |
| `gpsea` | 0.9.14 | 0.9.13 | wheel | high | high pypi.pth.added; high behavior.added.net.host; medium behavior.added.code.dynamic |
| `ppkt2synergy` | 0.1.1 | 0.1.0 | wheel | high | high pypi.pth.added; high behavior.added.net.host; medium behavior.added.code.dynamic |
| `pyphetools` | 0.9.120 | 0.9.119 | wheel | high | high pypi.pth.added; high behavior.added.net.host; medium behavior.added.code.dynamic |
| `memoryos` | 2.0.34 | 2.0.33 | wheel | high | high behavior.added.exec.dropped; medium file.executable.added; medium behavior.added.net.outbound |

## What fired on detected samples (HIGH+, once per sample)

| Rule | Samples |
|---|---|
| `behavior.added.exec.process` | 13 |
| `behavior.added.exec.dropped` | 9 |
| `pypi.pth.added` | 8 |
| `behavior.added.net.host` | 7 |
| `behavior.added.net.outbound` | 5 |
| `behavior.added.code.obfuscated` | 4 |
| `behavior.added.exec.download` | 3 |
| `behavior.added.code.dynamic` | 2 |
| `file.executable.disguised` | 2 |

## False alarms on clean updates

The latest release of each of the 500 most downloaded PyPI projects
(hugovk/top-pypi-packages), diffed against the stable release before it.

- clean updates analyzed: 489 (not analyzed: 11)
- **flagged at HIGH or above: 0 (0.0%)**
- flagged at MEDIUM or above: 30 (6.1%)

Not analyzed, by reason:

- 9: fewer than two stable releases with files
- 1: turncoat: limit exceeded: torch-2.14.1-cp314-cp314t-manylinux_2_28_x86_64.whl is 528 MiB, over the 256 MiB download limit
- 1: turncoat: limit exceeded: pyspark-4.2.1.tar.gz is 429 MiB, over the 256 MiB download limit

Timing: median 326 ms per diff (offline, release build).
