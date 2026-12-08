# Item 17 public site

The five plain static pages are `index.html` (Home), `proof.html`, `start.html`, `compare.html`, and `roadmap.html`. They share `site.css`, `site.js`, navigation, and footer links. Copy the contents of this directory to a web root and serve with any static server. There is no build, package install, third-party asset, or analytics configuration.

## Caddy

Use a dedicated web root, not the repository root. The same Caddy `file_server` serves all five pages: `/` serves Home, and the other pages use their `.html` paths. The header policy is unchanged. Point the public DNS name at the serving host and configure Caddy:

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

Open `http://127.0.0.1:8000/` and follow each local navigation link. Check that each page marks its own link as current and that every local fragment lands on its section. Use `proof.html#proof`, `proof.html#chain`, `proof.html#limits`, `start.html#start`, and `compare.html#fit` instead of the former Home fragments.

On Home, switch among the request states. On Proof, check that the full tally and transcript are visible on arrival, Replay animates the transcript without changing the tally, and Pause stops both the transcript and the chain’s moving dot. Expand the scrubbed excerpt and toggle the forged-token control. On Get started, copy a command; on Compare, expand a FAQ. At 360 px, confirm that the nav wraps, the Proof chain stacks vertically, and only long code blocks scroll sideways. With reduced motion or JavaScript disabled, the full transcript, tally, and static diagrams should remain readable. Check both system color schemes. With Caddy, also inspect the response headers; the Python preview verifies files and interactions, not the deployed header policy.

Keep claims tied to the sources in the HTML comments. From the checkout root, run `tools/scrub-check --allow tools/scrub-allow.txt .` to scan all five pages with the repository’s public-domain allowlist. Run `tools/scrub-check --text` separately on the decoded terminal and proof excerpts. Pilot B’s counts come from the skeptic review, not the framework’s unit tests or the quickstart. The framework firewall TEST is a different probe.
