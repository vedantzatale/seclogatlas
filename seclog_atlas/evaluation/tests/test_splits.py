"""DG-02: chronological, campaign-aware split; no campaign spans two splits."""

import pytest

from seclog_atlas.detection.tests.conftest import ev
from seclog_atlas.evaluation.splits import campaigns_from_attacks, chronological_campaign_split


def stream(n=100):
    return [ev(i * 10) for i in range(n)]


def test_fractions_and_chronology():
    events = stream()
    split = chronological_campaign_split(events, {})
    assert split.counts() == {"train": 50, "validation": 20, "test": 30}
    order = {"train": 0, "validation": 1, "test": 2}
    ranks = [order[split.assignment[e.event_id]] for e in events]
    assert ranks == sorted(ranks)


def test_boundary_inside_campaign_moves_to_nearer_edge():
    events = stream()
    attacks = {e.event_id: "INC-X" for e in events[45:53]}     # straddles the nominal 50% cut
    split = chronological_campaign_split(events, attacks)
    assert len({split.assignment[e] for e in attacks}) == 1
    assert split.boundaries[0]["moved_because_of"] == ["INC-X"]
    assert split.campaigns["INC-X"]["split"] in ("train", "validation")


def test_same_timestamp_events_share_a_split():
    events = [ev(i // 2 * 10) for i in range(100)]             # pairs share a timestamp
    split = chronological_campaign_split(events, {})
    for a, b in zip(events[::2], events[1::2]):
        assert split.assignment[a.event_id] == split.assignment[b.event_id]


def test_redteam_events_are_clustered_into_campaigns_by_gap():
    events = [ev(0), ev(100), ev(10_000), ev(10_050)]
    attacks = {e.event_id: "redteam" for e in events}
    campaigns = campaigns_from_attacks(attacks, {e.event_id: e.event_time for e in events})
    assert [(c.key, c.events) for c in campaigns] == [("redteam#1", 2), ("redteam#2", 2)]


def test_invalid_fractions_and_collapsed_splits_rejected():
    with pytest.raises(ValueError):
        chronological_campaign_split(stream(), {}, (0.5, 0.5, 0.1))
    events = stream()
    # Covers both nominal cuts (index 50 and 70); both move to its end, leaving validation empty.
    covers_both_cuts = {e.event_id: "INC-BIG" for e in events[20:76]}
    with pytest.raises(ValueError, match="collapsed"):
        chronological_campaign_split(events, covers_both_cuts)
    # A campaign around only part of the middle is fine: boundaries move, all splits stay non-empty.
    middle = chronological_campaign_split(events, {e.event_id: "INC-MID" for e in events[40:80]})
    assert all(middle.counts().values())
