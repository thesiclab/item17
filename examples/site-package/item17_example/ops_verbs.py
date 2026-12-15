"""An optional fixed read-only operation. It takes neither arguments nor stdin."""
from adapt.ops_base import Plan, Refusal
from adapt.ops_verbs import OpsVerb


def _prepare(ctx, argv, body):
    if argv:
        raise Refusal("example-check takes no arguments")
    return Plan(["root-example-check"], {}, ["Check that the example ops verb is available"],
                lambda: (0, b"example check available\n", b""))


def ops_verbs(site):
    return [OpsVerb("example-check", ("root-example-check",), _prepare)]
