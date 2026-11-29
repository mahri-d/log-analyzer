import json

from authguard.cli import build_parser, load_config, timed
from authguard.generator import DEFAULT_CONFIG


def test_parses_generate_command():
    args = build_parser().parse_args(["generate", "--config", "cfg.json"])
    assert args.command == "generate"
    assert args.config == "cfg.json"


def test_parses_analyze_command_with_defaults():
    args = build_parser().parse_args(["analyze", "data/auth.log"])
    assert args.logs == ["data/auth.log"]
    assert args.top_n == 10


def test_load_config_merges_over_defaults(tmp_path):
    override = tmp_path / "cfg.json"
    override.write_text(json.dumps({"days": 5}))
    config = load_config(str(override))
    assert config["days"] == 5
    assert config["num_users"] == DEFAULT_CONFIG["num_users"]


def test_load_config_defaults_when_no_path():
    assert load_config(None) == DEFAULT_CONFIG


def test_timed_preserves_function_name():
    @timed
    def example():
        return 42

    assert example.__name__ == "example"
    assert example() == 42
