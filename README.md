# DepAudit

[![CI](https://github.com/Kimo-GHub/depaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/Kimo-GHub/depaudit/actions/workflows/ci.yml)

DepAudit reads the dependency files of a Python or Node project and tells you which packages have
known vulnerabilities, how severe they are, and which version to upgrade to. The vulnerability data
comes from [OSV.dev](https://osv.dev).

```
$ depaudit examples/demo
pyyaml 5.3  [PyPI]
  examples/demo/requirements.txt:1
  CRITICAL  CVE-2020-14343  Improper Input Validation in PyYAML [fixed in 5.4; affects <5.4]
  CRITICAL  CVE-2020-1747   Improper Input Validation in PyYAML [fixed in 5.3.1; affects >=5.1b7,
                            <5.3.1]
  -> Upgrade to 5.4 (no known vulnerabilities).
...
3 package versions checked, 12 vulnerabilities in 3 packages (2 critical, 4 high, 6 medium).
```

## Install

DepAudit needs Python 3.10 or newer.

```
git clone https://github.com/Kimo-GHub/depaudit
cd depaudit
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install .
```

## Use

```
depaudit                         # audit the current directory
depaudit path/to/project         # audit another directory or a single file
depaudit --fail-on high          # exit with 1 only for high and critical problems
depaudit --ignore CVE-2020-1747  # leave out a problem you have reviewed
depaudit -f json -o report.json  # also: markdown, sarif
```

`depaudit --help` lists every option.

| Exit code | Meaning |
| --- | --- |
| 0 | Nothing at or above the `--fail-on` level |
| 1 | Vulnerabilities found |
| 2 | The audit could not be completed, for example because the network is down |

### In GitHub Actions

```yaml
- uses: actions/checkout@v6
- uses: Kimo-GHub/depaudit@main
  with:
    path: .
    fail-on: high
```

The report appears in the job summary.

## What it reads

| File | Versions checked |
| --- | --- |
| `requirements.txt`, `*requirements*.txt` | Pinned versions. For a range, the newest release on PyPI that matches it |
| `package-lock.json`, `npm-shrinkwrap.json` | Every installed package, direct and indirect |
| `package.json`, when there is no lockfile | Direct dependencies. For a range, the newest release on npm that matches it |

## How it works

1. **Parse.** The files are only read as text. Nothing is installed or executed.
2. **Look up.** All package versions go to OSV in one batch request. Only names and versions are sent.
3. **Merge.** The same vulnerability is often published by several databases. Advisories that share an
   identifier are counted once.
4. **Find a safe version.** DepAudit takes the lowest release that fixes every problem, then checks
   that release again, and repeats until it is clean. This matters: lodash 4.18.0 fixes
   CVE-2026-4800 but is itself vulnerable to CVE-2026-2950, so DepAudit suggests 4.18.1.
5. **Report.** As text, JSON, Markdown or SARIF.

## Limits

- It finds only published vulnerabilities, and does not tell you whether your code uses the
  vulnerable part of a package.
- Indirect Python dependencies are checked only if they are listed, for example by `pip freeze`
  or `pip-compile`.
- Severity is the highest one given by a merged advisory. If only a CVSS 4 score is published, the
  severity is shown as unknown, and unknown always counts as a failure.
- Dependencies from Git, URLs or local folders cannot be looked up. They are listed as not checked;
  use `--strict` to fail on them.

Mature alternatives are [pip-audit](https://github.com/pypa/pip-audit),
[`npm audit`](https://docs.npmjs.com/cli/commands/npm-audit) and
[OSV-Scanner](https://github.com/google/osv-scanner).

## Development

```
pip install -e ".[dev]"
pytest
ruff check .
```

The tests run offline. `tests/data/node_semver.json` holds answers from npm's own `semver` package,
which the version matching has to agree with.

`tools/compare.py` runs `pip-audit` or `npm audit` on a file and lists every difference with DepAudit.

## License

[MIT](LICENSE)
