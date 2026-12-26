# Item 17 public site

The plain static pages are `index.html` (Home), `proof.html`, `start.html` (Install), `doors.html`, `compare.html`, `roadmap.html`, and `pricing.html`. They share `site.css`, `site.js`, navigation, and footer links. `.well-known/security.txt` is the security contact file. `item17-fleet-brochure-dark.pdf` is the brochure linked from the Fleet section of `pricing.html`; when you replace it, update its SHA-256 in `tools/scrub-allow.txt`. Copy the contents of this directory, including that hidden folder, to a web root and serve with any static server. There is no build or package install. Analytics runs only on the production hostname. The site serves the tracker as a static asset; only the collector needs the Worker. Site content works without either endpoint.

The pinned tracker in `u/m.js` comes from [Umami v3.5.0](https://github.com/umami-software/umami/tree/v3.5.0/src/tracker) and includes the upstream MIT license in its banner. It was built using the [upstream Rollup recipe](https://github.com/umami-software/umami/blob/v3.5.0/rollup.tracker.config.js) with `COLLECT_API_ENDPOINT=/c`. Before the license banner, its SHA-256 is `1c8e93e9510d56dad1a4530b6449c5212c87fd5d8d4d0a15495ba8dfeee225dd`.

## Deploy

The site is a static-assets Cloudflare Worker, `item17-site`, served at `item17.thesiclab.ai` (`wrangler.jsonc` at the
repository root). `.github/workflows/deploy-site.yml` deploys it from `main` after the operator approves the
`production` environment. `_headers` is applied by Workers static assets; `.assetsignore` keeps this README out of the
upload. Check a deploy with `curl -sI https://item17.thesiclab.ai/` (the security headers from `_headers` must appear).

## Local smoke test

From the checkout root, bind the preview to loopback:

```sh
python3 -m http.server 8000 --bind 127.0.0.1 --directory site
```

Open `http://127.0.0.1:8000/` and follow each local navigation link. Check that each page marks its own link as current and that every local fragment lands on its section. Use `proof.html#proof`, `proof.html#chain`, `proof.html#limits`, `start.html#start`, and `compare.html#fit` instead of the former Home fragments.

On Home, switch among the request states. On Proof, check that the full tally and transcript are visible on arrival, Replay animates the transcript without changing the tally, and Pause stops both the transcript and the chain’s moving dot. Expand the scrubbed excerpt and toggle the forged-token control. On Install and Doors, copy a command; on Compare, expand a FAQ. At 360 px, confirm that the nav wraps, the Proof chain stacks vertically, and only long code blocks scroll sideways. With reduced motion or JavaScript disabled, the full transcript, tally, and static diagrams should remain readable. Check both system color schemes. With Caddy, also inspect the response headers; the Python preview verifies files and interactions, not the deployed header policy.

Keep claims tied to the sources in the HTML comments. From the checkout root, run `tools/scrub-check --allow tools/scrub-allow.txt .` to scan all pages with the repository’s public-domain allowlist. Run `tools/scrub-check --text /dev/stdin` separately, with each decoded terminal or proof excerpt on standard input. Pilot B’s counts come from the skeptic review, not the framework’s unit tests or the quickstart. The framework firewall TEST is a different probe.
