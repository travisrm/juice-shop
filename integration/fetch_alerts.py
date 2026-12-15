"""
Read the token from the GITHUB_TOKEN environment variable. If it's missing, exit with a clear error message.
Call GET https://api.github.com/repos/travisrm/juice-shop/code-scanning/alerts with state=open and per_page=100, using the same two headers as above.
Handle pagination. You have 149 alerts, and GitHub returns at most 100 per request, so you need to keep requesting pages until there are no more.
Print the total count, then one line per alert: #number  tool  severity  path:line."""

import requests
import os
import sys
import re
import hashlib

# Create token variable from PS env
token = os.environ.get("GITHUB_TOKEN")

# If token is invalid, exit with error message
if not token:
    sys.exit("Error: GITHUB_TOKEN is not set. In PowerShell, run: $env:GITHUB_TOKEN = \"your-token\"")

# Create header and url variables
headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
url = "https://api.github.com/repos/travisrm/juice-shop/code-scanning/alerts"

# Create param and response variables
params = {"state": "open", "per_page": 100}
# response = requests.get(url, params=params, headers=headers)

# If response is invalid, close with error message
# response.raise_for_status()

# Create alerts list for json to test
# alerts = response.json()
# print(len(alerts))

# Create all_alerts list for all alerts
# Loop through all pages to get all alerts
all_alerts = []
while url:
    response = requests.get(url, params=params, headers=headers)
    response.raise_for_status()
    page = response.json()
    all_alerts.extend(page)
    params = None
    if "next" in response.links:
        url = response.links["next"]["url"]
    else:
        url = None
    
# print(len(all_alerts))
# print(all_alerts[0]["number"])

'''
test code

for alert in all_alerts:
    num = alert["number"]
    tool = alert["tool"]["name"]
    severity = alert["rule"].get("security_severity_level") or alert["rule"]["severity"]
    file_path = alert["most_recent_instance"]["location"]["path"]
    line = alert["most_recent_instance"]["location"]["start_line"]
    print(f"#{num} {tool} {severity} {file_path}:{line}")
'''

def package_name(finding):
    # Pulls name from message in alert for Trivy
    pkg = re.search(r"Package: (\S+)", finding)
    if pkg:
        return pkg.group(1)
    return None

def normalize(alert):
    # Flatten code scanning alert into dictionary
    num = alert["number"]
    tool = alert["tool"]["name"]
    rule_id = alert["rule"]["id"]
    severity = alert["rule"].get("security_severity_level") or alert["rule"]["severity"]
    file_path = alert["most_recent_instance"]["location"]["path"]
    line = alert["most_recent_instance"]["location"]["start_line"]
    url = alert["html_url"]
    message = alert["most_recent_instance"]["message"]["text"]
    pkg = package_name(message)
    return {"number":num, "tool":tool, "package":pkg, "rule_id":rule_id, "severity":severity, "file_path":file_path, "line":line, "url":url}

# List of all alerts
findings = [normalize(alert) for alert in all_alerts]

#print(findings[:2])
# Create grouping dictionary and group related findings
groups = {}
def group_key(finding):
    if finding["tool"] == "Trivy":
        return ("Trivy", finding["package"])
    elif finding["tool"] == "Semgrep OSS":
        return ("Semgrep OSS", finding["rule_id"], finding["file_path"])
    elif finding["tool"] == "Gitleaks":
        return ("Gitleaks", finding["rule_id"], finding["file_path"], finding["line"])
    else:
        return (finding["tool"], finding["rule_id"], finding["file_path"], finding["line"])

# grouping loop that creates a dictionary (groups) of key:value pairs (ie: {("Trivy", "tar"): [#329, #328]}) for related findings to reduce duplicate tickets.
for finding in findings:
    key = group_key(finding)
    groups.setdefault(key, []).append(finding)

"""# Testing/Debugging
print("findings:", len(findings))
print("groups:", len(groups))
print("findings in groups:", sum(len(v) for v in groups.values()))

for key, items in list(groups.items())[:1]:
    print(items, key)"""

# Lower index = worse. Covers GitHub's security levels and the tools' own labels.
SEVERITY_ORDER = ["critical", "high", "error", "medium", "warning", "low", "note"]

def worst_severity(items):
    # Pick the most severe value in the group; ignore anything not in the list
    known = [i["severity"].lower() for i in items if i["severity"] and i["severity"].lower() in SEVERITY_ORDER]
    if not known:
        return "unknown"
    return min(known, key=SEVERITY_ORDER.index)

def to_urgency(severity):
    # ServiceNow urgency: "1" high, "2" medium, "3" low
    if severity in ("critical", "high", "error"):
        return "1"
    if severity in ("medium", "warning"):
        return "2"
    return "3"

def build_ticket(key, items):
    # builds ticket variables for one group of findings for service now integration
    tool = key[0]
    count = len(items)
    noun = "finding" if count == 1 else "findings"

    if tool == "Trivy":
        title = f"[Trivy] {key[1]}: {count} {noun}"
    elif tool == "Semgrep OSS":
        rule = key[1].split(".")[-1]          # keep only the meaningful last part
        title = f"[Semgrep] {rule} in {key[2]} ({count} {noun})"
    elif tool == "Gitleaks":
        title = f"[Gitleaks] {key[1]} in {key[2]}:{key[3]}"
    else:
        title = f"[{tool}] {count} {noun}"

    lines = [f"- {i['rule_id']} | {i['severity']} | {i['file_path']}:{i['line']} | {i['url']}" for i in items]
    severity = worst_severity(items)
    urgency = to_urgency(severity)

    # Stable, fixed-length ID for de-duplication (ServiceNow limits the field's length)
    readable_key = ":".join(str(part) for part in key)
    correlation_id = "appsec-" + hashlib.sha256(readable_key.encode()).hexdigest()[:40]

    return {
        "short_description": title[:160],
        "description": f"Group: {readable_key}\nWorst severity: {severity}\n\n" + "\n".join(lines),
        "urgency": urgency,
        "impact": urgency,
        "correlation_id": correlation_id,
    }

# Creating tickets and skipping dupes
SN_URL = f"https://{os.environ['SN_INSTANCE']}.service-now.com/api/now/table/incident"
SN_AUTH = (os.environ["SN_USER"], os.environ["SN_PASSWORD"])
SN_HEADERS = {"Accept": "application/json", "Content-Type": "application/json"}

def ticket_exists(correlation_id):
    # Is there already an active incident for this group?
    r = requests.get(SN_URL, auth=SN_AUTH, headers=SN_HEADERS, params={
        "sysparm_query": f"correlation_id={correlation_id}^active=true",
        "sysparm_fields": "number",
        "sysparm_limit": 1,
    })
    r.raise_for_status()
    return len(r.json()["result"]) > 0

def create_ticket(ticket):
    r = requests.post(SN_URL, auth=SN_AUTH, headers=SN_HEADERS, json=ticket)
    r.raise_for_status()
    return r.json()["result"]["number"]

created = skipped = 0
for key, items in list(groups.items()):     # test with 2 first; remove [:2] when it works
    ticket = build_ticket(key, items)
    if ticket_exists(ticket["correlation_id"]):
        skipped += 1
        continue
    number = create_ticket(ticket)
    created += 1
    print(f"{number}  {ticket['short_description']}")

print(f"Created {created}, skipped {skipped} already open")