import os, requests, json
base = f"https://{os.environ['SN_INSTANCE']}.service-now.com"
r = requests.get(f"{base}/api/now/table/incident",
                 auth=(os.environ["SN_USER"], os.environ["SN_PASSWORD"]),
                 params={"sysparm_limit": 1},
                 headers={"Accept": "application/json"})
print(r.status_code)
print(r.url)        # the final URL the request ended up at
print(r.history)    # any redirects along the way
print(json.dumps(r.json(), indent = 2))       # ServiceNow's error message