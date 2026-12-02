import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from reachability import check_reachability, classify, describe_route_path

SOURCE_EXTENSIONS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
SKIP_DIRS = {"node_modules", ".git", ".next", "dist", "build", "coverage", "out"}


def resolve_npm_command() -> str:
    """Resolve npm executable across Windows (.cmd) and POSIX platforms."""
    if os.name == "nt":
        for candidate in ("npm.cmd", "npm.exe", "npm"):
            found = shutil.which(candidate)
            if found:
                return found
    found = shutil.which("npm")
    if found:
        return found
    raise FileNotFoundError("Could not find `npm` on PATH.")


def run_npm_audit(target_dir: Path) -> dict[str, Any]:
    """Run `npm audit --json` in `target_dir` and return parsed JSON."""
    npm_cmd = resolve_npm_command()
    proc = subprocess.run(
        [npm_cmd, "audit", "--json"],
        cwd=target_dir,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )

    stdout = proc.stdout.strip()
    if not stdout:
        raise RuntimeError(
            f"`npm audit --json` produced no output (exit code {proc.returncode}).\n"
            f"stderr: {proc.stderr.strip()}"
        )

    try:
        return json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"Failed to parse JSON from `npm audit --json` (exit code {proc.returncode}): {exc}\n"
            f"stdout snippet: {stdout[:500]}"
        ) from exc


def run_npm_explain(target_dir: Path, package_name: str) -> dict[str, Any]:
    """Run `npm explain <package_name>` and inspect dependency tree explanation."""
    npm_cmd = resolve_npm_command()
    proc = subprocess.run(
        [npm_cmd, "explain", package_name],
        cwd=target_dir,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )

    combined_output = f"{proc.stdout}\n{proc.stderr}".strip()
    not_found = (
        proc.returncode != 0
        or "no dependencies found matching" in combined_output.lower()
        or "npm error code e404" in combined_output.lower()
    )

    return {
        "in_dependency_tree": not not_found and bool(proc.stdout.strip()),
        "returncode": proc.returncode,
        "output": proc.stdout.strip(),
    }


def find_package_in_audit(audit_data: dict[str, Any], package_name: str) -> dict[str, Any]:
    """Check npm audit JSON (v2+ `vulnerabilities` or legacy `advisories`) for a package."""
    target = package_name.strip().lower()
    matches: list[dict[str, Any]] = []

    vulns = audit_data.get("vulnerabilities")
    if isinstance(vulns, dict):
        for pkg_key, entry in vulns.items():
            if not isinstance(entry, dict):
                continue
            entry_name = str(entry.get("name", pkg_key)).lower()
            if pkg_key.lower() == target or entry_name == target:
                via_items: list[str] = []
                for item in entry.get("via", []):
                    if isinstance(item, dict):
                        title = item.get("title") or item.get("url") or item.get("source")
                        sev = item.get("severity")
                        via_items.append(f"{title} ({sev})" if sev else str(title))
                    else:
                        via_items.append(str(item))

                matches.append({
                    "format": "vulnerabilities",
                    "package": entry.get("name", pkg_key),
                    "severity": entry.get("severity"),
                    "isDirect": entry.get("isDirect"),
                    "range": entry.get("range"),
                    "fixAvailable": entry.get("fixAvailable"),
                    "via": via_items,
                    "nodes": entry.get("nodes", []),
                })

    advisories = audit_data.get("advisories")
    if isinstance(advisories, dict):
        for adv_id, adv in advisories.items():
            if not isinstance(adv, dict):
                continue
            module_name = str(adv.get("module_name", "")).lower()
            if module_name == target:
                findings = [
                    f.get("version")
                    for f in adv.get("findings", [])
                    if isinstance(f, dict) and f.get("version")
                ]
                matches.append({
                    "format": "advisories",
                    "id": adv_id,
                    "package": adv.get("module_name"),
                    "severity": adv.get("severity"),
                    "title": adv.get("title"),
                    "url": adv.get("url"),
                    "vulnerable_versions": adv.get("vulnerable_versions"),
                    "patched_versions": adv.get("patched_versions"),
                    "recommendation": adv.get("recommendation"),
                    "versions_found": findings,
                })

    error_info = audit_data.get("error")
    mentioned_in_error = False
    if isinstance(error_info, dict):
        err_blob = json.dumps(error_info).lower()
        mentioned_in_error = target in err_blob

    return {
        "found": len(matches) > 0,
        "matches": matches,
        "mentioned_in_error": mentioned_in_error,
        "error": error_info if mentioned_in_error else None,
    }


def is_package_installed(target_dir: Path, package_name: str, explain_info: dict[str, Any]) -> bool:
    """Check if `package_name` is installed via `npm explain`, `node_modules`, or `package-lock.json`."""
    if explain_info.get("in_dependency_tree"):
        return True

    pkg = package_name.strip()
    if not pkg:
        return False

    pkg_path = target_dir / "node_modules" / Path(*pkg.split("/"))
    if pkg_path.exists():
        return True

    lockfile = target_dir / "package-lock.json"
    if lockfile.is_file():
        try:
            lock_data = json.loads(lockfile.read_text(encoding="utf-8", errors="replace"))
            packages = lock_data.get("packages")
            if isinstance(packages, dict):
                suffix = f"/node_modules/{pkg}"
                for key in packages:
                    if key == f"node_modules/{pkg}" or key.endswith(suffix):
                        return True
            dependencies = lock_data.get("dependencies")
            if isinstance(dependencies, dict) and pkg in dependencies:
                return True
        except Exception:
            pass

    return False


def find_package_import_path(target_dir: Path, package_name: str) -> str | None:
    """Scan project source files for imports of `package_name` and return first matching path."""
    escaped = re.escape(package_name.strip())
    specifier = rf"""{escaped}(?:/[^"'`\s]+)?"""
    patterns = [
        re.compile(rf"""\brequire\s*\(\s*["'`]{specifier}["'`]\s*\)"""),
        re.compile(rf"""\bimport\s*\(\s*["'`]{specifier}["'`]\s*\)"""),
        re.compile(rf"""\b(?:import|export)\s+(?:[^"'`]+?\s+from\s+)?["'`]{specifier}["'`]"""),
    ]

    for root, dirs, files in os.walk(target_dir):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for filename in files:
            file_path = Path(root) / filename
            if file_path.suffix.lower() not in SOURCE_EXTENSIONS:
                continue
            try:
                content = file_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if any(pat.search(content) for pat in patterns):
                return str(file_path.relative_to(target_dir))

    return None


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run `npm audit` and `npm explain` on a directory and check if a package is installed and imported."
    )
    parser.add_argument("directory", help="Path to the Node.js project directory")
    parser.add_argument("package", help="Package name to check (e.g., minimist)")
    parser.add_argument(
        "--audit-json",
        help="Use a saved `npm audit --json` file (e.g. scanner-results/C04-web-reachable/"
             "C04-web-reachable-npm-audit.json) instead of running npm audit live",
    )
    args = parser.parse_args()

    target_dir = Path(args.directory).resolve()
    if not target_dir.is_dir():
        print(f"Error: Directory does not exist: {target_dir}", file=sys.stderr)
        return 2

    # --- Vulnerability status (needed to tell SAFE apart from the others) ---
    vulnerable: bool | None = None
    try:
        if args.audit_json:
            audit_data = json.loads(Path(args.audit_json).read_text(encoding="utf-8", errors="replace"))
        else:
            audit_data = run_npm_audit(target_dir)
        vulnerable = find_package_in_audit(audit_data, args.package)["found"]
    except Exception as exc:
        # Not fatal: the rest still runs, and the classification becomes UNKNOWN.
        print(f"Warning: could not get audit results ({exc})", file=sys.stderr)

    # --- Installed? (npm explain, then node_modules / package-lock.json fallback) ---
    try:
        explain_info = run_npm_explain(target_dir, args.package)
    except Exception as exc:
        print(f"Warning: npm explain failed ({exc}); falling back to lockfile", file=sys.stderr)
        explain_info = {}
    installed = is_package_installed(target_dir, args.package, explain_info)

    # --- Imported + reachable (routes -> controllers -> services -> scripts) ---
    sites = check_reachability(target_dir, args.package)
    print(
        f"Package {args.package} installed: {'YES' if installed else 'NO'}  |  "
        f"imported: {'YES' if sites else 'NO'}  |  "
        f"route path: {describe_route_path(sites)}  |  "
        f"final classification: {classify(installed, vulnerable, sites)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())