# Item 17 public site

`index.html` and `roadmap.html` are plain static pages. Copy the contents of this directory to a web root and serve with any static server. There is no build, package install, third-party asset, or analytics configuration.

## Caddy

Use a dedicated web root, not the repository root. Point the public DNS name at the serving host and configure Caddy:

```caddyfile
item17.mabus.ai {
    root * /srv/www/item17
    header {
        Content-Security-Policy "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'none'; script-src 'self'; style-src 'self'; connect-src 'none'; font-src 'none'"
        X-Content-Type-Options "nosniff"
        X-Frame-Options "DENY"
        Referrer-Policy "no-referrer"
        Permissions-Policy "camera=(), microphone=(), geolocation=()"
        Strict-Transport-Security "max-age=31536000"
    }
    file_server {
        hide _headers README.md
    }
}
```

`_headers` is for Cloudflare Pages and static hosts that support its syntax. Caddy and the Python preview server do not read it. A Cloudflare proxy in front of Caddy still needs the Caddy headers; use validated TLS to the origin (Full (strict)). Update both header definitions together.

## Local smoke test

From the checkout root, bind the preview to loopback:

```sh
python3 -m http.server 8000 --bind 127.0.0.1 --directory site
```

Open `127.0.0.1:8000/` and follow Roadmap and Evidence without following external links. Check that the full tally and transcript are visible on arrival, Replay animates the excerpt without changing the tally, Pause stops both transcript and moving dots, and the request-state and forged-token controls work. Expand the scrubbed excerpt and a FAQ, and copy a command. At 360 px, confirm that the chain stacks vertically and only long code blocks scroll sideways. With reduced motion or JavaScript disabled, the full transcript, tally, and static path should remain readable. Check both system color schemes. With Caddy, also inspect the response headers; the Python preview verifies files and interactions, not the deployed header policy.

Keep claims tied to the sources in the HTML comments. Exercise the privacy checker with `tools/scrub-check --text` on the decoded terminal and proof excerpts before publishing. Pilot B’s counts come from the skeptic review, not the framework’s unit tests or the quickstart. The framework firewall TEST is a different probe.
