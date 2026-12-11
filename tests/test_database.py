from cve_seeker.core.cache import SqliteCache
from cve_seeker.core.database import Database


def test_project_run_and_persistence(tmp_path):
    db = Database(tmp_path / "t.db")
    pid = db.get_or_create_project("proj")
    assert db.get_or_create_project("proj") == pid  # idempotent
    run = db.start_run(pid)

    db.save_asset(pid, run, {"original": "example.com", "normalized": "example.com", "asset_type": "domain"})
    db.save_port(pid, run, "1.1.1.1", 443, "shodan_internetdb")
    db.save_cve(pid, run, "CVE-1", {"cve": "CVE-1", "priority": "High", "pocs": []})
    db.save_poc(pid, run, "CVE-1", "https://github.com/a/b", {"url": "https://github.com/a/b"})
    db.finish_run(run, {"total_cves": 1})

    assert db.cves_for_run(run)["CVE-1"]["priority"] == "High"
    assert db.assets_for_run(run)[0]["normalized"] == "example.com"
    assert db.pocs_for_run(run)[0]["url"] == "https://github.com/a/b"
    assert db.latest_finished_run_id(pid) == run
    db.close()


def test_previous_run_lookup(tmp_path):
    db = Database(tmp_path / "t.db")
    pid = db.get_or_create_project("p")
    r1 = db.start_run(pid)
    db.finish_run(r1, {})
    r2 = db.start_run(pid)
    db.finish_run(r2, {})
    assert db.latest_finished_run_id(pid) == r2
    assert db.previous_run_id(pid, r2) == r1
    db.close()


def test_cache_ttl(tmp_path):
    db = Database(tmp_path / "t.db")
    cache = SqliteCache(db, ttl=10_000, enabled=True)
    cache.set("ns", "k", {"v": 1})
    assert cache.get("ns", "k") == {"v": 1}
    expired = SqliteCache(db, ttl=-1, enabled=True)  # force expiry
    assert expired.get("ns", "k") is None
    db.close()


def test_cache_stats_and_clear(tmp_path):
    db = Database(tmp_path / "t.db")
    cache = SqliteCache(db, ttl=10_000, enabled=True)
    cache.set("nvd", "a", 1)
    cache.set("nvd", "b", 2)
    cache.set("epss", "c", 3)
    stats = db.cache_stats()
    assert stats["entries"] == 3
    assert stats["by_namespace"] == {"nvd": 2, "epss": 1}
    # clear one namespace
    assert db.clear_cache("nvd") == 2
    assert db.cache_stats()["entries"] == 1
    # clear everything
    assert db.clear_cache() == 1
    assert db.cache_stats()["entries"] == 0
    db.close()
