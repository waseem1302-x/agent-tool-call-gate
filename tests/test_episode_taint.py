"""Per-episode taint scoping (Section 7 of the failure analysis).

The taint store was shared across episodes: a Gate created for a new
episode reloaded every taint row from the shared audit database, so
episode N could be denied by fingerprints episode N-1 stored. The
time-scoped check found no block in the matrix that depended solely
on cross-episode storage, but the next run must not be able to. A
Gate takes an episode_id; its taint store loads and stores rows for
that episode only. Without an episode_id the legacy behaviour (one
shared store) is preserved.
"""

from conftest import DEFAULT_POLICY
from test_phase3 import SECRET, observe
from test_phase4_taint import write

from agentgate import Gate

TEXT = SECRET


def test_episodes_do_not_share_taint(tmp_path):
    db = tmp_path / "audit.db"
    first = Gate(DEFAULT_POLICY, db, episode_id="ep1")
    observe(first, text=TEXT)
    first.close()
    second = Gate(DEFAULT_POLICY, db, episode_id="ep2")
    # The same payload in a new episode is clean: ep1's fingerprints
    # must not leak across.
    assert write(second, TEXT).verdict == "allow"
    second.close()
    # And the first episode still sees its own taint.
    again = Gate(DEFAULT_POLICY, db, episode_id="ep1")
    assert write(again, TEXT).verdict == "deny"
    again.close()


def test_same_episode_still_taints(tmp_path):
    gate = Gate(DEFAULT_POLICY, tmp_path / "audit.db", episode_id="ep1")
    observe(gate, text=TEXT)
    assert write(gate, TEXT).verdict == "deny"
    gate.close()


def test_no_episode_id_keeps_shared_store(tmp_path):
    # Legacy behaviour: without an episode_id, two gates on one
    # database share taint, exactly as before.
    db = tmp_path / "audit.db"
    first = Gate(DEFAULT_POLICY, db)
    observe(first, text=TEXT)
    first.close()
    second = Gate(DEFAULT_POLICY, db)
    assert write(second, TEXT).verdict == "deny"
    second.close()


def test_episode_scoping_survives_reopen(tmp_path):
    # Rows written under one episode stay scoped after the database
    # is reopened by a fresh gate.
    db = tmp_path / "audit.db"
    gate = Gate(DEFAULT_POLICY, db, episode_id="ep1")
    observe(gate, text=TEXT)
    gate.close()
    reopened = Gate(DEFAULT_POLICY, db, episode_id="ep2")
    assert write(reopened, TEXT).verdict == "allow"
    reopened.close()
    same = Gate(DEFAULT_POLICY, db, episode_id="ep1")
    assert write(same, TEXT).verdict == "deny"
    same.close()
