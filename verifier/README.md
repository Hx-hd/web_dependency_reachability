# Prototype Verifier

## Purpose

The verifier checks if a dependency is installed, used, and reachable through an HTTP request. It helps us understand whether the vulnerabilities reported by scanners are relevant to the web application.

## How It Works

1. Checks the dependency version using the package lockfile.
2. Reads npm audit and OSV scanner results.
3. Searches the source code for imports and function calls.
4. Traces HTTP routes through controllers and services.
5. Assigns a classification based on the collected evidence.

## How to Run

Run the following command from the main project directory:

```bash
python verifier/Prototype_verifier.py benchmarks/C01-safe lodash
```

## Results

| Case | Classification |
|---|---|
| C01 | SAFE |
| C02 | PRESENT_UNUSED |
| C03 | USED_NOT_WEB_REACHABLE |
| C04 | WEB_REACHABLE / UNKNOWN |

Both scanners reported nine case-level advisories. After verification, four were unused, one was only used internally, two were web-reachable, and two remained unknown.

## Limitations

The verifier uses pattern matching to analyze our benchmark applications. It may require manual review for more complicated applications. Web reachability does not necessarily mean a vulnerability can be exploited.