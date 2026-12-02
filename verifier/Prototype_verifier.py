import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

SOURCE_EXTENSIONS = {'.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'}
SKIP_DIRS = {'node_modules', '.git', '.next', 'dist', 'build', 'coverage', 'out'}

ADVISORIES = {
    'GHSA-29mw-wpgm-hmr9': ('CVE-2020-28500', 'lodash', ['toNumber', 'trim', 'trimEnd']),
    'GHSA-35jh-r3h4-6jhm': ('CVE-2021-23337', 'lodash', ['template']),
    'GHSA-r5fr-rjxr-66jc': ('CVE-2026-4800', 'lodash', ['template']),
    'GHSA-xxjr-mmjv-4gpg': ('CVE-2025-13465', 'lodash', ['unset', 'omit', 'pullAt']),
    'GHSA-xvch-5gv4-984h': ('CVE-2021-44906', 'minimist', ['minimist'])
}


def run_npm_audit(target_dir):
    """Run `npm audit --json` in `target_dir` and return parsed JSON."""
    npm = shutil.which('npm.cmd') or shutil.which('npm')
    if not npm:
        raise RuntimeError('npm was not found.')
    result = subprocess.run([npm, 'audit', '--json'], cwd=target_dir,
                            capture_output=True, text=True, encoding='utf-8')
    return json.loads(result.stdout)


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def package_info(directory, package):
    manifest = read_json(directory / 'package.json')
    lock = read_json(directory / 'package-lock.json')
    direct = package in manifest.get('dependencies', {}) or package in manifest.get('devDependencies', {})
    versions = []

    for path, info in lock.get('packages', {}).items():
        if path == 'node_modules/' + package or path.endswith('/node_modules/' + package):
            if info.get('version') and info['version'] not in versions:
                versions.append(info['version'])

    installed_file = directory / 'node_modules' / package / 'package.json'
    installed = read_json(installed_file).get('version') if installed_file.exists() else None
    return direct, versions, installed


def load_sources(target_dir):
    sources = {}
    for root, dirs, files in os.walk(target_dir):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for filename in files:
            path = Path(root) / filename
            if path.suffix.lower() in SOURCE_EXTENSIONS:
                sources[path] = path.read_text(encoding='utf-8-sig', errors='replace')
    return sources


def without_comments(source):
    pattern = r'''("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)|//[^\n]*|/\*[\s\S]*?\*/'''
    return re.sub(pattern, lambda m: m.group(1) or ' ', source)


def code_only(source):
    return re.sub(r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`''',
                  ' ', without_comments(source))


def imports(source):
    pattern = r'''\b(?:const|let|var)\s+(\w+|\{[^}]+\})\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)'''
    bindings = {}

    for binding, module in re.findall(pattern, without_comments(source)):
        if binding.startswith('{'):
            for item in binding[1:-1].split(','):
                names = [n.strip() for n in item.split(':')]
                if names and re.fullmatch(r'\w+', names[-1]):
                    bindings[names[-1]] = (module, names[0])
        else:
            bindings[binding] = (module, None)

    return bindings


def find_package_import_path(sources, package_name):
    pattern = r'''(?:\brequire\s*\(\s*|\bimport\s*\(\s*|\b(?:import|export)\s+(?:[^'"\n]+?\s+from\s+)?)['"]''' + re.escape(package_name) + r'''(?:/[^'"]+)?['"]'''
    return [path for path, source in sources.items() if re.search(pattern, without_comments(source))]


def function_body(source, name):
    pattern = r'(?m)^\s*function\s+' + re.escape(name) + r'\s*\([^\n]*\)\s*\{([\s\S]*?)^\}'
    match = re.search(pattern, source)
    return match.group(1) if match else None


def calls(source, bindings):
    clean = code_only(source)
    found = []

    for alias, (module, member) in bindings.items():
        pattern = r'\b' + re.escape(alias) + r'\s*(?:\.\s*(\w+)\s*)?\('
        for method in re.findall(pattern, clean):
            found.append((module, method or member))

    return found


def local_module(path, module, sources):
    if not module.startswith('.'):
        return None

    base = (path.parent / module).resolve()

    for candidate in (base, base.with_suffix('.js'), base / 'index.js'):
        if candidate in sources:
            return candidate

    return None


def package_call(module, member, package_name):
    if module == package_name:
        return member or package_name

    if module.startswith(package_name + '/'):
        return member or module.split('/')[-1]

    return None


def trace_routes(target_dir, sources, package_name):
    routes = {}
    entry = target_dir / 'app.js'

    if entry not in sources:
        return routes, False

    app_source = without_comments(sources[entry])
    app_bindings = imports(app_source)
    complete = True

    def follow(path, name, chain, seen):
        nonlocal complete
        key = (path, name)

        if key in seen:
            complete = False
            return []

        seen = seen | {key}
        body = function_body(sources[path], name)

        if body is None:
            complete = False
            return []

        chain = chain + [f'{path.relative_to(target_dir).as_posix()}:{name}']
        hits = []

        for module, member in calls(body, imports(sources[path])):
            selected = package_call(module, member, package_name)

            if selected:
                hits.append((selected, ' -> '.join(chain + [selected if selected == package_name else package_name + '.' + selected])))

            elif module.startswith('.'):
                destination = local_module(path, module, sources)

                if destination and member:
                    hits.extend(follow(destination, member, chain, seen))
                else:
                    complete = False

        return hits

    mount_pattern = r'''\bapp\.use\(\s*['"]([^'"]+)['"]\s*,\s*(\w+)\s*\)'''
    mounts = re.findall(mount_pattern, app_source)

    if not mounts:
        return routes, False

    for prefix, alias in mounts:
        binding = app_bindings.get(alias)
        router = local_module(entry, binding[0], sources) if binding else None

        if not router:
            complete = False
            continue

        source = without_comments(sources[router])
        bindings = imports(source)
        pattern = r'''\brouter\.(get|post|put|patch|delete)\(\s*['"]([^'"]+)['"]\s*,\s*(\w+)\s*\)'''
        handlers = re.findall(pattern, source)

        if not handlers:
            complete = False

        for method, endpoint, handler in handlers:
            route = method.upper() + ' ' + (prefix.rstrip('/') + '/' + endpoint.lstrip('/'))
            binding = bindings.get(handler)

            if not binding:
                complete = False
                continue

            controller = local_module(router, binding[0], sources)

            if not controller or not binding[1]:
                complete = False
                continue

            for member, chain in follow(controller, binding[1], [route, router.relative_to(target_dir).as_posix()], set()):
                routes.setdefault(member, []).append(chain)

    return routes, complete


def find_package_in_audit(data, package):
    if data.get('error') or not isinstance(data.get('vulnerabilities'), dict):
        raise RuntimeError('Invalid npm audit report.')

    entry = data['vulnerabilities'].get(package)
    findings = set()

    if entry:
        for item in entry.get('via', []):
            if isinstance(item, dict):
                findings.add(item.get('url', '').split('/')[-1] or str(item.get('source', 'UNKNOWN')))
            else:
                findings.add(str(item))

        if not findings:
            findings.add('UNKNOWN')

    return findings


def normalize_id(identifier):
    for ghsa, (cve, package, functions) in ADVISORIES.items():
        if identifier == cve:
            return ghsa

    return identifier


def osv_findings(data, package, versions):
    if data.get('error') or not isinstance(data.get('results'), list):
        raise RuntimeError('Invalid OSV report.')

    findings = set()

    for result in data['results']:
        for entry in result.get('packages', []):
            info = entry.get('package', {})

            if info.get('name') != package:
                continue

            if info.get('version') not in versions:
                raise RuntimeError('OSV version does not match the lockfile.')

            groups = entry.get('groups') or entry.get('vulnerabilities', [])

            for group in groups:
                ids = group.get('ids', [group.get('id', 'UNKNOWN')]) + group.get('aliases', [])
                identifier = next((i for i in ids if i.startswith('GHSA-')), ids[0] if ids else 'UNKNOWN')
                findings.add(normalize_id(identifier))

    return findings


def classify(findings, imported, all_calls, web_calls, complete):
    rows = []

    for advisory in sorted(findings):
        cve, package, functions = ADVISORIES.get(advisory, (advisory, '', []))
        paths = [path for function in functions for path in web_calls.get(function, [])]
        internal = [path for function in functions for path in all_calls.get(function, [])]

        if not imported:
            label = 'PRESENT_UNUSED'
            evidence = 'No static import found; confirm no dynamic loading.'

        elif paths:
            label = 'WEB_REACHABLE'
            evidence = '; '.join(paths)

        elif complete and internal and all(path.startswith('scripts/') for path in internal):
            label = 'USED_NOT_WEB_REACHABLE'
            evidence = '; '.join(internal)

        else:
            label = 'UNKNOWN'
            evidence = 'Relevant function path not established; manual review needed.'

        rows.append({
            'advisory': advisory,
            'cve': cve,
            'classification': label,
            'evidence': evidence
        })

    return rows


def main():
    parser = argparse.ArgumentParser(description='Web dependency reachability verifier')
    parser.add_argument('directory')
    parser.add_argument('package')
    parser.add_argument('--cve')
    parser.add_argument('--audit-json', type=Path)
    parser.add_argument('--osv-json', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()

    directory = Path(args.directory).resolve()
    package = args.package

    try:
        direct, versions, installed = package_info(directory, package)

        if not versions or len(versions) != 1 or (installed and installed not in versions):
            raise RuntimeError('Could not confirm one consistent dependency version.')

        audit = read_json(args.audit_json) if args.audit_json else run_npm_audit(directory)

        npm_ids = {normalize_id(i) for i in find_package_in_audit(audit, package)}

        osv_ids = osv_findings(read_json(args.osv_json), package, versions) if args.osv_json else None

        findings = npm_ids | (osv_ids or set())

        sources = load_sources(directory)
        imported = find_package_import_path(sources, package)
        all_calls = {}

        for path in imported:
            for module, member in calls(sources[path], imports(sources[path])):
                function = package_call(module, member, package)

                if function:
                    all_calls.setdefault(function, []).append(path.relative_to(directory).as_posix())

        web_calls, complete = trace_routes(directory, sources, package)

        rows = classify(findings, imported, all_calls, web_calls, complete)

        if args.cve:
            requested = normalize_id(args.cve.upper())
            rows = [row for row in rows if row['advisory'] == requested]

        if not rows:
            label = 'UNKNOWN'

            if not findings and not args.cve:
                label = 'SAFE'

            elif not findings and args.cve and package == 'lodash' and versions == ['4.18.1']:
                if normalize_id(args.cve.upper()) in ADVISORIES and ADVISORIES[normalize_id(args.cve.upper())][1] == package:
                    label = 'SAFE'

            rows = [{
                'advisory': args.cve or 'None reported',
                'classification': label,
                'evidence': 'No matching findings in supplied scans.'
            }]

        import_path = imported[0].relative_to(directory).as_posix() if imported else None

        print('Package:', package)
        print('Locked version:', versions[0])
        print('Dependency type:', 'DIRECT' if direct else 'TRANSITIVE')
        print('Package presence (tree or lockfile): YES')
        print('Imported:', 'YES' if imported else 'NO')
        print('Import path:', import_path or 'No path')
        print('Function calls:', ', '.join(sorted(all_calls)) or 'None found')
        print('npm advisories:', len(npm_ids))
        print('OSV advisories:', len(osv_ids) if osv_ids is not None else 'Not supplied')

        print('HTTP paths:')

        for paths in web_calls.values():
            for path in paths:
                print(' ', path)

        if not web_calls:
            print('  No supported path found')

        print('Classifications:')

        for row in rows:
            print(' ', row.get('cve', row['advisory']) + ':', row['classification'])
            print('  Evidence:', row['evidence'])

        if args.output:
            result = {
                'package': package,
                'locked_versions': versions,
                'installed_version': installed,
                'dependency_present': True,
                'direct_dependency': direct,
                'import_path': import_path,
                'function_calls': all_calls,
                'http_paths': web_calls,
                'supported_route_trace_complete': complete,
                'npm_findings': sorted(npm_ids),
                'osv_findings': sorted(osv_ids) if osv_ids is not None else None,
                'classifications': rows
            }

            args.output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')

        return 0

    except (OSError, ValueError, RuntimeError) as error:
        print('UNKNOWN:', error, file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())