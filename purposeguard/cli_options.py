"""Argument handling shared by review and assessment identity commands."""
from argparse import Action


class StoreOnce(Action):
    """Reject a second selection, even if its value is identical."""
    def __call__(self, parser, namespace, values, option_string=None):
        marker = "_supplied_" + self.dest
        if getattr(namespace, marker, False):
            parser.error("option may only be supplied once")
        setattr(namespace, marker, True)
        setattr(namespace, self.dest, values)
