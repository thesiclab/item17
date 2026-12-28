# Calling doors from a job

Run `gw reports GET /latest` inside the installed class, or use the standard-library client:

```python
from item17_client import gw

status, headers, body = gw.request("reports", "GET", "/latest")
```

The class must grant the door and a row that matches the method and path. The client returns the upstream HTTP status, headers and body; a gate or bridge refusal raises `gw.Refused`. Extra headers go in `headers={...}`, or in `gw --header 'Name: value'`; the gate decides which ones reach the service (see [docs/doors.md](../docs/doors.md)). Neither client retries a call. A private-network class connects to its own bridge, and the upstream credential is only attached behind the gate.
