# Doors

A door lets your agent's session use one HTTP service without holding its key. The session asks the mint for a short
pass, the gate checks the door's tier rows, and agentgateway adds the sealed key as one request header:

```
item17-door NAME METHOD /PATH  ->  mint (pass)  ->  gate (tier rows)  ->  agentgateway /NAME/  ->  the service
```

Every door is built the same way, by code, never by hand.

## The door file

One JSON file per door, installed root-owned as `/etc/<prefix>/doors/<door>.json`. No doors are installed by default.
Supply the site-specific service, upstream, headers, rows and test in that file. Example:

```json
{
  "v": 1,
  "door": "open-webui",
  "service": "Open WebUI admin API, as its admin account",
  "upstream": "https://api.example.com",
  "auth": {"header": "Authorization", "prefix": "Bearer "},
  "rows": [
    {"id": "open-webui-read", "methods": ["GET", "HEAD"], "tier": "free", "action": "...", "what": "..."},
    {"id": "open-webui-secret-read", "methods": ["GET", "HEAD"], "paths": ["*api_key*", "*config*"],
     "tier": "window", "action": "...", "what": "..."},
    {"id": "open-webui-write", "methods": ["POST", "PUT", "PATCH", "DELETE"], "tier": "window",
     "action": "...", "what": "..."}
  ],
  "test": {"method": "GET", "path": "/api/models", "expect": 200},
  "limits": ["reads that can return a key or secret config need the window too"],
  "probe": {"path": "/api/v1/users/all", "access": "admin"}
}
```

- `upstream`: `https://host[:port]`. Plain `http` only to a private or loopback address.
- `rows`: up to 8. Every method needs a row without `paths`. A request takes every row it matches; the strictest
  tier wins. `paths` are lower-case patterns, `*` matches anything. A row that allows a write is never `free`, except
  in a door marked `"money": true`: a loopback signer whose spending limits the chain enforces (the
  [wallet door](wallet.md)). Row ids start with `<door>-`.
- `test`: a read that must answer `expect` (a 2xx) through the door.
- `limits` (optional): what does not work through the door, one line each, for the access map.
- `probe` (optional): a read run at install. `<door>.probe.json` records `at`, `path`, `status`, and, when it answers
  2xx, `access` (the kind the file declares, such as `admin`) and `account` (the value at the dotted key the file
  names in `account`, such as `login`). Trailcam's access map reads it.

The tests carry the Open WebUI and GitHub doors: `tests/fixtures/doors/`.

## Add, remove, check

As root, from the installed framework (`/usr/local/lib/<prefix>-fw`):

```sh
tools/item17-native door add open-webui.json
tools/item17-native door remove open-webui
tools/item17-native door doctor
tools/item17-native seal NAME --for api.example.com --test /v1/me [--header X-Api-Key]
```

> **Experimental:** `trailcam door add|remove|doctor` and `trailcam seal` are planned Trailcam shortcuts for these
> commands. They are experimental and probably do not work yet; use `tools/item17-native` as shown above.

`door add` shows its plan, asks `y/N`, reads the key at a hidden prompt (or from stdin, for a vault reader piping it),
writes its undo, then runs three steps in this order and stops at the first failure:

1. **mint**: the key is sealed with `systemd-creds` (TPM when there is one; otherwise the host key, the weaker trial
   mode) for agentgateway only.
2. **gate**: the door's rows are added to the tier list.
3. **agentgateway**: the door file is installed, the config is generated and loaded. TEST calls the door as the
   operator and checks that `nobody` is refused. The probe's answer is recorded.

If a step fails, it takes back what it did, in reverse, and says where it stopped. `door remove` runs the same in
reverse: route, tier rows, sealed key. `seal NAME --for HOST` is a generic door: `https://HOST`, the key in
`Authorization: Bearer` (or `--header`), reads free, writes need the window.

## What the generator refuses

`agentgateway/gen.py --doors` (and every `door add` and `door remove`) writes the gateway config only when:

- every door file is valid and has its sealed key and all its tier rows;
- every sealed gateway key belongs to a door or a class route (no key without a route);
- the live config is the one the generator last wrote (`config.yaml.sha256`): a hand-added route is refused.

Otherwise it writes nothing and agentgateway keeps the last good config. `door doctor` lists every door, says which
step each one is missing, and reports the same problems plus any `door-*` route that has no door file.

## The gate

The gate decides each door request from the tier list and the window. A Free row runs. A Window row runs while the
window is open. Anything else is refused with the row and what it needs; the gate does not park door requests.
