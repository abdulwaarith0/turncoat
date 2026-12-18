# turncoat evaluation: PyPI packages malicious from their first release

Dataset: DataDog/malicious-software-packages-dataset, `samples/pypi/malicious_intent` (typosquats,
dependency-confusion probes, stealers). There is no clean release to diff against, so
each package's earliest version in the dataset is inspected as a new package. Two views:

- **install**: `turncoat inspect --strict`, what runs as the package arrives (setup.py
  when pip builds an sdist, `.pth` files on every Python start, and the code they reach).
  `--strict` keeps full severity; the samples' ages are unknown, which `inspect` treats
  the same way.
- **import**: what the package's code does when it is imported, from a diff against an
  empty package. `inspect` doesn't report this: most packages do something at import.

Samples are extracted copies, not the files PyPI served; the few with no metadata get a
synthetic one with the name and version.

## Summary

- packages: 1816
- analyzed: 1805
- skipped: 11
- **install view, HIGH or above: 1592/1805 (88.2%)**
- install view, MEDIUM or above: 1592/1805 (88.2%)
- import view, HIGH or above: 313/1805 (17.3%)
- either view, HIGH or above: 1666/1805 (92.3%)

Skipped, by reason:

- 11: no_python_code

Analyzed, by file kind: sdist 1654, wheel 151

## By year discovered

| Year | Packages | Install HIGH+ | Either HIGH+ |
|---|---|---|---|
| 2022 | 250 | 193 (77.2%) | 198 (79.2%) |
| 2023 | 962 | 929 (96.6%) | 945 (98.2%) |
| 2024 | 389 | 330 (84.8%) | 370 (95.1%) |
| 2025 | 121 | 87 (71.9%) | 89 (73.6%) |
| 2026 | 83 | 53 (63.9%) | 64 (77.1%) |

## What fired, install view (HIGH+, once per package)

| Rule | Packages |
|---|---|
| `behavior.added.exec.process` | 954 |
| `behavior.added.net.outbound` | 487 |
| `behavior.added.net.host` | 364 |
| `behavior.added.code.obfuscated` | 243 |
| `behavior.added.code.dynamic` | 226 |
| `behavior.added.net.send` | 189 |
| `behavior.added.exec.dropped` | 22 |
| `behavior.added.pkg.install` | 11 |

## What fired, import view (HIGH+, once per package)

| Rule | Packages |
|---|---|
| `behavior.added.net.outbound` | 144 |
| `behavior.added.code.dynamic` | 133 |
| `behavior.added.code.obfuscated` | 111 |
| `behavior.added.exec.process` | 110 |
| `behavior.added.net.send` | 54 |
| `behavior.added.net.host` | 49 |
| `behavior.added.exec.dropped` | 2 |

## Missed in both views

139 packages. Their highest finding in either view:

- nothing: 134
- medium: 5

## False alarms on clean packages

The latest release of each of the 500 most downloaded PyPI projects
(hugovk/top-pypi-packages), inspected the same two ways, as if each were new.

- analyzed: 489 (not analyzed: 2)
- **install view, HIGH or above: 7 (1.4%)**
- install view, MEDIUM or above: 7 (1.4%)
- import view, HIGH or above: 86 (17.6%)

| Rule, install view (HIGH+, once per package) | Packages |
|---|---|
| `behavior.added.net.send` | 4 |
| `pypi.pth.added` | 2 |
| `behavior.added.exec.process` | 1 |
| `behavior.added.code.dynamic` | 1 |
| `behavior.added.pkg.install` | 1 |
| `behavior.added.net.outbound` | 1 |
| `behavior.added.exec.dropped` | 1 |

| Rule, import view (HIGH+, once per package) | Packages |
|---|---|
| `behavior.added.net.outbound` | 43 |
| `behavior.added.code.dynamic` | 42 |
| `behavior.added.exec.process` | 13 |

Flagged at install, HIGH+:

- `awscli` 1.46.3: `behavior.added.exec.dropped` awscli/customizations/codedeploy/systems.py
- `coverage` 7.18.0: `pypi.pth.added` a1_coverage.pth
- `fsspec` 2026.9.0: `behavior.added.net.send` fsspec/implementations/github.py
- `ipython` 9.19.1: `behavior.added.net.send` IPython/lib/display.py
- `pygments` 2.21.0: `behavior.added.net.send` pygments/lexers/_lua_builtins.py
- `setuptools` 84.2.1: `pypi.pth.added` distutils-precedence.pth
- `textual` 8.2.8: `behavior.added.net.send` textual/demo/_project_stargazer_updater.py

Not analyzed, by reason:

- 1: turncoat: limit exceeded: torch-2.15.0-cp315-cp315t-manylinux_2_28_x86_64.whl is 513 MiB, over the 256 MiB download limit
- 1: turncoat: limit exceeded: pyspark-4.3.0.tar.gz is 434 MiB, over the 256 MiB download limit

Timing: median 7 ms per `inspect` (offline, release build).
