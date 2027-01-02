# Reading list results and metrics

## Three ways lists page

Check which shape a list returned before you conclude you have seen everything.

- `page` and `page_size`, with `count` and `next` in the result: `list_servers`, `list_alerts`, `list_approval_requests`, `list_iam_users`, `list_latest_metrics`, and most other lists. When `count` is larger than what you have, call again with the `next` page number.
- `list_activity_logs`, `list_server_logs`, `list_webftp_logs`, and `work_session_timeline` return a `pagination` object. Read `pagination.stopped_because`. On `page_bound`, pass `pagination.next_cursor` back for more available entries. On `upstream_error`, say the list is incomplete and follow the retry guidance. At `end_of_list` or `unpaginated_server`, check `pagination.complete` before treating the result as the whole list. When `work_session_timeline` includes `pagination.history_start`, report that earlier activity was unavailable. Further pages cannot recover it.
- `page` and `limit`: `list_commands` (default 20), `list_events`, `search_events`, and `work_session_list`, all newest first, plus `list_system_users`, `list_system_groups`, and `list_system_packages`. `limit` is the page size, at most 100. When `count` is larger than what you have, call again with the `next` page number and the same `limit`; `page` counts in that size, so changing it skips rows.

`work_session_records` returns one page at a time: pass `data.next` back as `cursor` until it is null.

Never describe a whole history from the first page.

Work Session, approval and session analysis results name only the servers you can reach. A list whose rows carry a `*_hidden` count above 0 gets a `hidden_targets_note` naming those rows; see [work-sessions.md](work-sessions.md#servers-you-cannot-see).

## Empty metrics

An empty metric is not by itself an outage.

- When the metrics feature is unavailable, the result says so with `error_code="workspace_extension_not_enabled"` (an admin has not turned it on) or `workspace_extension_plan_required` (the plan does not include it).
- `available: false` with a message such as "No CPU data available" means the feature answered but has no points for that window. Call `get_collection_profile` for the server: it reports whether metrics collection is enabled and which metrics are not collected and why.
- Realtime metrics cover at most the last 12 hours.
