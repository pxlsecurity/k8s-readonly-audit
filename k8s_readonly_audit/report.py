"""Markdown, JSON and HTML reports."""

import html
import json

from .checks import CIS_BENCHMARK, SEVERITIES

MAX_ITEMS = 40


def summary_counts(findings):
    return {sev: sum(1 for f in findings if f["severity"] == sev) for sev in SEVERITIES}


def to_json(snapshot, findings):
    return json.dumps({"tool": "k8s-readonly-audit", "version": snapshot.get("version"), "context": snapshot["context"],
                       "collected": snapshot["collected"], "server_version": snapshot.get("server_version"),
                       "cis_benchmark": CIS_BENCHMARK,
                       "summary": summary_counts(findings), "unreadable": snapshot.get("unreadable", {}),
                       "findings": findings}, indent=2)


def to_markdown(snapshot, findings):
    res = snapshot["resources"]
    counts = summary_counts(findings)
    out = ["# Kubernetes security review", "",
           f"- Cluster context: `{snapshot['context']}`",
           f"- Kubernetes version: {snapshot.get('server_version', 'unknown')}",
           f"- Collected: {snapshot['collected']}",
           f"- Scope: {', '.join(snapshot['namespaces_filter']) if snapshot.get('namespaces_filter') else 'all namespaces'}",
           f"- Read: {len(res.get('nodes', []))} nodes, {len(res.get('namespaces', []))} namespaces, "
           f"{len(res.get('pods', []))} pods, {len(res.get('services', []))} services, "
           f"{len(res.get('configmaps', []))} ConfigMaps, {len(res.get('secrets', []))} secrets (names only)",
           f"- Method: {snapshot.get('kubectl_calls', '?')} read-only kubectl commands. Nothing was created, changed "
           "or deleted. Secret values were never requested.", "",
           "## Summary", "", "| Severity | Findings |", "|---|---|"]
    out += [f"| {sev.capitalize()} | {counts[sev]} |" for sev in SEVERITIES] + [""]
    out += ["| ID | Severity | Finding | Affected | CIS |", "|---|---|---|---|---|"]
    out += [f"| {f['id']} | {f['severity'].capitalize()} | {f['title']} | {len(f['items'])} | "
            f"{', '.join(f.get('cis') or []) or '-'} |" for f in findings]
    out += ["", f"The CIS column gives the matching recommendations of the {CIS_BENCHMARK}, where one exists.", ""]
    if snapshot.get("unreadable"):
        out += ["## Not reviewed", "", "The account used could not read these, so the related checks are incomplete:", ""]
        out += [f"- {name}: {reason}" for name, reason in sorted(snapshot["unreadable"].items())] + [""]
    logs = snapshot.get("logs") or {}
    if logs.get("swept"):
        out += [f"Container logs: the most recent lines of {logs.get('containers', 0)} container(s) were checked for "
                "credentials" + (" (stopped at the configured maximum)" if logs.get("capped") else "") + ".", ""]
    else:
        out += ["Container logs were not checked (run with `--logs` to include them).", ""]
    out += ["## Findings", ""]
    for f in findings:
        out += [f"### {f['id']} {f['title']}", "", f"**Severity:** {f['severity'].capitalize()}"
                + (f" &nbsp; **CIS:** {', '.join(f['cis'])}" if f.get("cis") else ""), "",
                f"**Why it matters:** {f['why']}", "", f"**What to do:** {f['fix']}", "",
                f"**Affected ({len(f['items'])}):**", ""]
        out += [f"- `{item}`" for item in f["items"][:MAX_ITEMS]]
        if len(f["items"]) > MAX_ITEMS:
            out.append(f"- and {len(f['items']) - MAX_ITEMS} more (see report.json)")
        out.append("")
    return "\n".join(out)


_CSS = """
:root{--bg:#fff;--fg:#16181d;--muted:#5d6470;--line:#d9dde3;--card:#f6f7f9;--critical:#b3261e;--high:#d9622b;
--medium:#b98900;--low:#2f6fb3;--info:#6b7280}
@media (prefers-color-scheme:dark){:root{--bg:#14161a;--fg:#e8eaee;--muted:#9aa2ae;--line:#2c313a;--card:#1c1f25;
--critical:#f2675d;--high:#f08a55;--medium:#e0b33a;--low:#6aa7e8;--info:#9aa2ae}}
*{box-sizing:border-box}body{background:var(--bg);color:var(--fg);font:15px/1.55 system-ui,sans-serif;margin:0;
padding:24px 16px}main{max-width:1000px;margin:auto}h1{margin:0 0 6px}h2{margin:32px 0 12px}
.meta{color:var(--muted);margin:0 0 20px}.meta code{color:var(--fg)}
.counts{display:flex;flex-wrap:wrap;gap:10px;margin:0 0 8px}.count{background:var(--card);border:1px solid var(--line);
border-radius:6px;padding:10px 16px;min-width:104px}.count b{display:block;font-size:26px;line-height:1.1}
.count span{color:var(--muted);font-size:13px}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%}th,td{border-bottom:1px solid var(--line);
padding:7px 10px;text-align:left;vertical-align:top}th{color:var(--muted);font-weight:600;font-size:13px}
td a{color:inherit}.sev{font-weight:700;white-space:nowrap}
.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}.info{color:var(--info)}
details{border:1px solid var(--line);border-left:5px solid var(--line);border-radius:6px;margin:0 0 10px;background:var(--card)}
details.critical{border-left-color:var(--critical)}details.high{border-left-color:var(--high)}
details.medium{border-left-color:var(--medium)}details.low{border-left-color:var(--low)}details.info{border-left-color:var(--info)}
details{color:var(--fg)}summary{cursor:pointer;padding:10px 14px;font-weight:600}summary small{color:var(--muted);font-weight:400}
.body{padding:0 14px 12px}.body p{margin:6px 0}ul{margin:6px 0;padding-left:20px}
code{font:13px ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere}.note{color:var(--muted)}
"""


def to_html(snapshot, findings):
    esc = html.escape
    res = snapshot["resources"]
    counts = summary_counts(findings)
    scope = ", ".join(snapshot["namespaces_filter"]) if snapshot.get("namespaces_filter") else "all namespaces"
    out = ["<!doctype html><html lang='en'><head><meta charset='utf-8'>",
           "<meta name='viewport' content='width=device-width,initial-scale=1'>",
           f"<title>Kubernetes security review</title><style>{_CSS}</style></head><body><main>",
           "<h1>Kubernetes security review</h1>",
           f"<p class='meta'>Cluster context <code>{esc(snapshot['context'])}</code> &middot; Kubernetes "
           f"{esc(str(snapshot.get('server_version', 'unknown')))} &middot; {esc(snapshot['collected'])} &middot; "
           f"scope: {esc(scope)}</p>", "<div class='counts'>"]
    out += [f"<div class='count'><b class='{sev}'>{counts[sev]}</b><span>{sev.capitalize()}</span></div>" for sev in SEVERITIES]
    out.append("</div>")
    out.append(f"<p class='note'>Read: {len(res.get('nodes', []))} nodes, {len(res.get('namespaces', []))} namespaces, "
               f"{len(res.get('pods', []))} pods, {len(res.get('services', []))} services, "
               f"{len(res.get('configmaps', []))} ConfigMaps, {len(res.get('secrets', []))} secrets (names only), with "
               f"{snapshot.get('kubectl_calls', '?')} read-only kubectl commands. Nothing was created, changed or "
               "deleted. Secret values were never requested; credentials found elsewhere are shown masked.</p>")
    if snapshot.get("unreadable"):
        out.append("<h2>Not reviewed</h2><p>The account used could not read these, so the related checks are "
                   "incomplete:</p><ul>" + "".join(f"<li>{esc(n)}: {esc(r)}</li>" for n, r in
                                                   sorted(snapshot["unreadable"].items())) + "</ul>")
    logs = snapshot.get("logs") or {}
    out.append("<p class='note'>" + (f"Container logs: the most recent lines of {logs.get('containers', 0)} container(s) "
               "were checked for credentials." if logs.get("swept") else "Container logs were not checked "
               "(run with <code>--logs</code> to include them).") + "</p>")
    out.append("<h2>Summary</h2><div class='wrap'><table><thead><tr><th>ID</th><th>Severity</th><th>Finding</th>"
               "<th>Affected</th><th>CIS</th></tr></thead><tbody>")
    for f in findings:
        out.append(f"<tr><td><a href='#{f['id']}'>{f['id']}</a></td><td class='sev {f['severity']}'>"
                   f"{f['severity'].capitalize()}</td><td>{esc(f['title'])}</td><td>{len(f['items'])}</td>"
                   f"<td class='note'>{esc(', '.join(f.get('cis') or [])) or '-'}</td></tr>")
    out.append(f"</tbody></table></div><p class='note'>The CIS column gives the matching recommendations of the "
               f"{esc(CIS_BENCHMARK)}, where one exists.</p><h2>Findings</h2>")
    for f in findings:
        opened = " open" if f["severity"] in ("critical", "high") else ""
        items = "".join(f"<li><code>{esc(i)}</code></li>" for i in f["items"][:MAX_ITEMS])
        if len(f["items"]) > MAX_ITEMS:
            items += f"<li>and {len(f['items']) - MAX_ITEMS} more (see report.json)</li>"
        out.append(f"<details id='{f['id']}' class='{f['severity']}'{opened}><summary><span class='sev {f['severity']}'>"
                   f"{f['severity'].capitalize()}</span> &middot; {f['id']} {esc(f['title'])} <small>({len(f['items'])} "
                   f"affected)</small></summary><div class='body'>"
                   + (f"<p class='note'>{esc(CIS_BENCHMARK)}: {esc(', '.join(f['cis']))}</p>" if f.get("cis") else "")
                   + f"<p><b>Why it matters:</b> {esc(f['why'])}</p>"
                   f"<p><b>What to do:</b> {esc(f['fix'])}</p><ul>{items}</ul></div></details>")
    out.append("</main></body></html>")
    return "".join(out)
