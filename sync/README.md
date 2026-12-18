# RuleProxy sync v1

Use an existing private HTTPS WebDAV collection with Basic authentication. Only use a server you trust. The profile includes proxy secrets in plaintext. Never publish it. Both clients access `ruleproxy.json` as UTF-8 JSON, up to 4 MiB including trailing spaces. See [profile.json](profile.json).

* `version` is the integer 1. Reject other versions without overwriting them.
* `yaml` is a portable YAML mapping (up to 2 MiB). Only source `proxies`, `proxy-groups`, `rules` and optional `dns` travel. Strip DNS listen addresses. Preserve original policy actions. Do not serialize compiled listeners, generated groups, runtime modes, API secrets, subscription URLs, metrics or logs.
* `order` is an ordered, unique list of node names. Append missing nodes in source order. Optional `selected` names a real node. Both switches default off. Ignore disabled fields on pull and preserve the server's existing values on upload where applicable. Local defaults apply if missing.
* Keep a private last verified snapshot per account. Merge independent edits by node/group name and merge rules, order, DNS and selection as separate units. Reject divergent edits, including update versus delete. Explicit upload or pull resolves conflicts. Validate before replacing a profile. Never change a running tunnel on pull.
* GET before writing. Use If-None-Match on creation and If-Match for strong ETags when available. Pad smaller bodies with ASCII spaces to the previous byte length. PUT then GET without caching and compare every byte before recording success. Reject redirects, malformed replies and oversized bodies.
* Android alone reads and writes `ruleproxy_android_apps.json` with `{"version":1,"packages":["org.example.app"]}`. Use the same write verification. Never change the device routing mode on restore.
