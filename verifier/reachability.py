"""Static reachability check: app.js -> routes -> controllers -> services -> package call.
Reads files as text only (CommonJS `require`, Express-style routes)."""
import json
import re
from pathlib import Path

LOCAL_REQUIRE = re.compile(r"""require\(\s*['"](\.{1,2}/[^'"]+)['"]\s*\)""")
ROUTE = re.compile(r"""\.(get|post|put|patch|delete)\(\s*['"](/[^'"]*)['"]\s*,\s*([\w.]+)""")


def read(path):
    """File text with comments removed."""
    text = path.read_text(encoding="utf-8", errors="replace")
    return re.sub(r"/\*.*?\*/|(?<![:\w])//[^\n]*", "", text, flags=re.S)


def resolve(from_file, spec):
    """'./routes/demoRoutes' -> the actual .js file."""
    base = (from_file.parent / spec).resolve()
    for p in (base, Path(f"{base}.js"), base / "index.js"):
        if p.is_file():
            return p


def bindings(path):
    """{local name: file} for lines like `const x = require('./x')` or `const { a, b } = require('./x')`."""
    out = {}
    for names, spec in re.findall(r"""(?:const|let|var)\s+(\{[^}]*\}|\w+)\s*=\s*require\(\s*['"](\.{1,2}/[^'"]+)['"]""", read(path)):
        for name in re.findall(r"\w+", names):
            out[name] = resolve(path, spec)
    return out


def walk(starts):
    """Follow local requires from `starts`. Returns {file: file that required it}."""
    parent, todo = {s: None for s in starts}, list(starts)
    while todo:
        current = todo.pop(0)
        for spec in LOCAL_REQUIRE.findall(read(current)):
            target = resolve(current, spec)
            if target and target not in parent:
                parent[target] = current
                todo.append(target)
    return parent


def chain(parent, file):
    out = [file]
    while parent[out[-1]]:
        out.append(parent[out[-1]])
    return out[::-1]


def package_calls(path, pkg):
    """Calls to `pkg` in a file (e.g. ['lodash.template()']), or None if the file doesn't require it."""
    text = read(path)
    m = re.search(rf"""(?:const|let|var)\s+(\{{[^}}]*\}}|\w+)\s*=\s*require\(\s*['"]{re.escape(pkg)}['"]""", text)
    if not m:
        return None
    if m.group(1).startswith("{"):  # const { template } = require('lodash')
        return [f"{pkg}.{n}()" for n in re.findall(r"\w+", m.group(1)) if re.search(rf"\b{n}\s*\(", text)]
    name = re.escape(m.group(1))     # const _ = require('lodash')
    calls = [f"{pkg}.{fn}()" for fn in sorted(set(re.findall(rf"(?<![\w.]){name}\.(\w+)\s*\(", text)))]
    if re.search(rf"(?<![\w.]){name}\s*\(", text):  # minimist(...)
        calls.append(f"{pkg}()")
    return calls


def check_reachability(target_dir, pkg):
    """Every file that requires `pkg`, with its route chain (None if no HTTP route leads to it)."""
    root = Path(target_dir).resolve()
    entry = resolve(root / "package.json", "./" + json.loads((root / "package.json").read_text()).get("main", "app.js"))
    route_files = [f for f in walk([entry]) if ROUTE.search(read(f))]
    from_routes = walk(route_files)
    sites = []
    for f in sorted(root.rglob("*.js")):
        calls = None if "node_modules" in f.parts else package_calls(f, pkg)
        if calls is not None:
            sites.append({"file": f.relative_to(root).as_posix(), "calls": calls,
                          "chain": chain(from_routes, f) if f in from_routes else None})
    return sites


def endpoints(path_chain):
    """Endpoints in the route file whose handler leads to the next file in the chain."""
    route_file = path_chain[0]
    routes = [(f"{m.upper()} {p}", h) for m, p, h in ROUTE.findall(read(route_file))]
    if len(path_chain) == 1:
        return [ep for ep, _ in routes]
    names, nxt = bindings(route_file), path_chain[1]
    hits = []
    for ep, handler in routes:
        owner, fn = handler.split(".")[0], handler.split(".")[-1]
        if names.get(owner) != nxt:
            continue
        if len(path_chain) > 2:  # does that handler's body use the following file?
            body = re.search(rf"function\s+{fn}\b.*?(?=\nfunction\s|\Z)|\b{fn}\s*=.*?(?=\n\S|\Z)", read(nxt), re.S)
            uses = [n for n, f in bindings(nxt).items() if f == path_chain[2]]
            if body and not any(re.search(rf"\b{n}\b", body.group()) for n in uses):
                continue
        hits.append(ep)
    return hits or [ep for ep, _ in routes]


def describe_route_path(sites):
    reachable = [s for s in sites if s["chain"]]
    if reachable:
        c = reachable[0]["chain"]
        return " → ".join([" or ".join(endpoints(c)), *[p.stem for p in c[1:]],
                           ", ".join(reachable[0]["calls"]) or "no call detected"])
    if sites:
        return "No HTTP route (only used in " + ", ".join(f"{s['file']} → {', '.join(s['calls'])}" for s in sites) + ")"
    return "No path"


def classify(installed, vulnerable, sites):
    if not installed or vulnerable is False:
        return "SAFE"
    if vulnerable is None:
        return "UNKNOWN"
    if not sites:
        return "PRESENT_UNUSED"
    if not any(s["chain"] for s in sites):
        return "USED_NOT_WEB_REACHABLE"
    return "WEB_REACHABLE"
