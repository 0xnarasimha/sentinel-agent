# Agent permissions — use pkexec, do not ask in chat

The human operator is not watching the dashboard or the chat at all times.
When an action needs elevated permission (install/uninstall packages,
system services, writing outside the repo/home, starting privileged
processes), **pop a desktop authorization prompt** instead of asking in chat:

```bash
pkexec --disable-environment <command...>
# or, for a pure "please approve this" prompt with no command side effects:
pkexec --disable-environment /bin/true
```

The operator sees the polkit dialog on the desktop and clicks-right/approves;
the command then runs. If pkexec is cancelled or unavailable, report that
fact once and stop — do not retry in a loop and do not fall back to asking
in chat repeatedly.

For actions the project itself needs (dashboard-triggered admin tasks), use
the same mechanism from the backend: `scripts/request_permission.sh`
(invoked by `POST /api/permissions/request`).

User-owned actions (editing files in this repo, running tests, serving the
dashboard on localhost) do **not** need pkexec — just do them.
