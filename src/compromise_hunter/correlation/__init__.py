"""CVE correlation: cross-reference host snapshots against a catalog of CVE cards."""
from compromise_hunter.correlation.cards import CveCard, load_cards
from compromise_hunter.correlation.correlator import correlate

__all__ = ["CveCard", "correlate", "load_cards"]
