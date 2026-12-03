#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Python3 script to generate an RSS feed XML file based on merged pull requests:
See https://github.com/OWASP/CheatSheetSeries/issues/186
Do not require to have a local copy of the GitHub repository.
Dependencies: pip install requests feedgen
"""
import sys
import json
from datetime import datetime, timezone

import requests
from feedgen.feed import FeedGenerator

# Define constants
# API to retrieve the list of PR
# See https://docs.github.com/en/rest/pulls/pulls#list-pull-requests for explanation
# Sort by last update: the default sort is by creation date, which leaves out PRs
# that were open for a while before being merged. A PR is updated when it is
# merged, so the most recently updated closed PRs include the latest merges.
# The API returns at most 100 items per page.
PR_API = "https://api.github.com/repos/OWASP/CheatSheetSeries/pulls?state=closed&sort=updated&direction=desc&per_page=100"
SITE_URL = "https://cheatsheetseries.owasp.org"

# Grab the list of open PR
print("[+] Grab the list of closed PR via the GitHub API...")
response = requests.get(PR_API)
if response.status_code != 200:
    print("Cannot load the list of PR content: HTTP %s received!" %  response.status_code)
    sys.exit(1)
pull_requests = response.json()

# Process the obtained list and generate the feed in memory
print("[+] Process the obtained list and generate the feed in memory (%s) items)..." % len(pull_requests))
feed_generator = FeedGenerator()
current_date = datetime.now(timezone.utc).strftime("%a, %d %B %Y %H:%M:%S GMT")  # Sun, 19 May 2002 15:21:36 GMT
feed_generator.id(SITE_URL + "/")
feed_generator.title("OWASP Cheat Sheet Series update")
feed_generator.description("List of the last updates on the content")
feed_generator.author({"name": "Core team", "email": "dominique.righetto@owasp.org"})
feed_generator.link({"href": SITE_URL + "/News.xml", "rel": "self"})
feed_generator.link({"href": "https://github.com/OWASP/CheatSheetSeries", "rel": "alternate"})
feed_generator.language("en")
feed_generator.icon(SITE_URL + "/assets/WebSite_Favicon.png")
feed_generator.pubDate(current_date)
feed_generator.lastBuildDate(current_date)
# Every PR merged after the oldest update in a full page is in the page. PRs merged
# earlier may be missing, so leave them out rather than publish a feed with gaps.
# Dates use the same ISO 8601 UTC format, so they compare as strings.
cutoff = pull_requests[-1]["updated_at"] if len(pull_requests) >= 100 else ""
# Take only merged PR, oldest merge first: each entry is added at the top of the feed
merged_pull_requests = sorted((pull_request for pull_request in pull_requests
                               if pull_request["merged_at"] is not None and pull_request["merged_at"] >= cutoff),
                              key=lambda pull_request: pull_request["merged_at"])
for pull_request in merged_pull_requests:
    # Convert merge date from 2019-08-25T06:36:35Z To Sun, 19 May 2002 15:21:36 GMT
    merge_date_src = pull_request["merged_at"]
    merge_date_dst = datetime.strptime(merge_date_src, "%Y-%m-%dT%H:%M:%SZ").strftime("%a, %d %B %Y %H:%M:%S GMT")
    feed_entry = feed_generator.add_entry()
    feed_entry.id(pull_request["html_url"])
    feed_entry.title(pull_request["title"])
    # Atom allows only one alternate link per entry with the same type and hreflang
    feed_entry.link({"href": pull_request["html_url"], "rel": "alternate"})
    feed_entry.pubDate(merge_date_dst)
    feed_entry.updated(merge_date_dst)
    contributors = []
    for assignee in pull_request["assignees"]:
        contributors.append({"name": assignee["login"], "uri": "https://github.com/%s" % assignee['login']})
    feed_entry.contributor(contributors)

# Save the feed to a XML file
print("[+] Save the feed to a XML file...")
feed_generator.atom_file("News.xml")
print("[+] Feed saved to 'News.xml'.")
