"""The secret_patterns entry point: extra secret shapes for the services this site uses.

The core refuses and scrubs the shapes every site has (Anthropic, GitHub, Telegram, AWS, private keys, PlanetScale,
JWTs; gate/verbs.py and client/item17_client/scrub.py). A site adds the token shapes of its own services here. Each
entry is (regex, what) or (regex, what, uses); `uses` is a subset of ("gate", "scrub"), default both:
  gate   the gate refuses a Telegram message holding it, in every content mode
  scrub  the job client's scrub() removes it (stamped into the client at install-core)
Pure data: the gate imports this module.
"""

SECRET_PATTERNS = [
    # a made-up service's API key shape ("exk_" and 24+ letters or digits); put your own services' documented shapes here
    (r"\bexk_[A-Za-z0-9]{24,}", "an example.com API key"),
]
