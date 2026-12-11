import cve_seeker.cli as cli
from cve_seeker.config import Config, remove_env_keys, update_env_file


def test_update_env_adds_and_updates(tmp_path):
    env = tmp_path / ".env"
    env.write_text("# comment\nEXISTING=1\nNVD_API_KEY=old\n")
    update_env_file(env, {"NVD_API_KEY": "new", "GITHUB_TOKEN": "tok"})
    text = env.read_text()
    assert "NVD_API_KEY=new" in text
    assert "GITHUB_TOKEN=tok" in text
    assert "EXISTING=1" in text  # preserved
    assert "# comment" in text   # comment preserved


def test_remove_env_keys(tmp_path):
    env = tmp_path / ".env"
    env.write_text("NVD_API_KEY=x\nGITHUB_TOKEN=y\nKEEP=1\n")
    _, removed = remove_env_keys(env, ["NVD_API_KEY"])
    assert removed == ["NVD_API_KEY"]
    text = env.read_text()
    assert "NVD_API_KEY" not in text
    assert "GITHUB_TOKEN=y" in text and "KEEP=1" in text


def test_config_load_from_env_file(tmp_path):
    env = tmp_path / ".env"
    env.write_text('NVD_API_KEY=abc\nCVESEEKER_MAX_WORKERS=4\n')
    cfg = Config.load(env_file=str(env))
    assert cfg.nvd_api_key == "abc"
    assert cfg.max_workers == 4
    # secret masked in redacted output
    assert cfg.redacted()["nvd_api_key"] == "***redacted***"


def test_output_dir_override_relocates_db_and_cache(tmp_path):
    # Regression: --output-dir / output_dir override must also move db + cache,
    # not leave them under the default LastScans/.
    cfg = Config.load(env_file=None, output_dir=str(tmp_path / "custom"))
    assert str(cfg.db_path).startswith(str(tmp_path / "custom"))
    assert str(cfg.cache_dir).startswith(str(tmp_path / "custom"))


def test_explicit_db_path_env_is_respected(tmp_path):
    cfg = Config.load(env_file=None, output_dir=str(tmp_path / "out"))
    cfg2 = Config.load(env_file=None, db_path=str(tmp_path / "elsewhere.db"))
    assert str(cfg.db_path).endswith("out/cveseeker.db")
    assert str(cfg2.db_path).endswith("elsewhere.db")


def test_cli_config_add_and_remove(tmp_path, capsys):
    env = tmp_path / ".env"
    rc = cli.main(["config", "--nvd-key", "SECRET123", "--env-file", str(env), "--quiet"])
    assert rc == 0
    assert "NVD_API_KEY=SECRET123" in env.read_text()
    out = capsys.readouterr().out
    assert "SECRET123" not in out  # key value never echoed
    assert "NVD_API_KEY=***" in out

    rc = cli.main(["config", "--remove-nvd-key", "--env-file", str(env), "--quiet"])
    assert rc == 0
    assert "NVD_API_KEY" not in env.read_text()


def test_cli_config_show(tmp_path, capsys):
    env = tmp_path / ".env"
    env.write_text("NVD_API_KEY=zzz\n")
    rc = cli.main(["config", "--show", "--env-file", str(env), "--quiet"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "redacted" in out
    assert "zzz" not in out
