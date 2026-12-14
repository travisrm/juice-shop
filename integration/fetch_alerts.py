"""
Read the token from the GITHUB_TOKEN environment variable. If it's missing, exit with a clear error message.
Call GET https://api.github.com/repos/travisrm/juice-shop/code-scanning/alerts with state=open and per_page=100, using the same two headers as above.
Handle pagination. You have 149 alerts, and GitHub returns at most 100 per request, so you need to keep requesting pages until there are no more.
Print the total count, then one line per alert: #number  tool  severity  path:line."""

import requests
