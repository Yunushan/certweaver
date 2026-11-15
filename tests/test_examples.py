from pathlib import Path

import yaml

from certweaver.config import load_config, validate_config
from certweaver.registry import project_root
from certweaver.render import write_inventory


def example_configs() -> list[Path]:
    return sorted((project_root() / "examples" / "configs").glob("*.yml"))


def test_every_example_validates() -> None:
    paths = example_configs()
    assert len(paths) >= 7
    for path in paths:
        result = validate_config(load_config(path))
        assert result.errors == [], f"{path}: {result.errors}"


def test_every_example_renders_parseable_inventory(tmp_path: Path) -> None:
    for path in example_configs():
        destination = tmp_path / f"{path.stem}-inventory.yml"
        write_inventory(load_config(path), destination)
        rendered = yaml.safe_load(destination.read_text(encoding="utf-8"))
        assert rendered["all"]["vars"]["certweaver_mode"]
        assert rendered["all"]["children"]


def test_fresh_cluster_profiles_do_not_require_an_uninstalled_monitoring_operator() -> None:
    for filename in ("rke2-ha.yml", "k3s-ha.yml"):
        config = load_config(project_root() / "examples" / "configs" / filename)
        assert not config["spec"]["addons"]["monitoring"]["prometheusRules"]


def test_single_node_kubernetes_example_is_explicitly_non_ha() -> None:
    config = load_config(project_root() / "examples/configs/existing-kubernetes-single.yml")
    assert config["spec"]["mode"] == "existing-kubernetes"
    assert not config["spec"]["addons"]["certManager"]["highAvailability"]
    assert not config["spec"]["addons"]["approverPolicy"]["highAvailability"]
    assert not config["spec"]["addons"]["trustManager"]["highAvailability"]
    assert not config["spec"]["addons"]["traefik"]["highAvailability"]
    result = validate_config(config)
    assert not result.errors
    assert any("single replica" in warning for warning in result.warnings)
