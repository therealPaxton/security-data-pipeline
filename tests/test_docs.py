"""Every Prometheus alert links to a runbook section that exists."""

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def github_anchor(heading: str) -> str:
    """GitHub's heading slug: lowercase, drop punctuation except '-', spaces become '-'."""
    slug = re.sub(r"[^\w\- ]", "", heading.strip().lower())
    return slug.replace(" ", "-")


def test_every_alert_has_a_runbook_section():
    rules = yaml.safe_load((ROOT / "prometheus/slo_rules.yml").read_text())
    alerts = [r for g in rules["groups"] for r in g["rules"] if "alert" in r]
    runbook = (ROOT / "docs/runbook.md").read_text()
    anchors = {github_anchor(h) for h in re.findall(r"^#{2,3} (.+)$", runbook, flags=re.M)}

    assert len(alerts) == 6
    for alert in alerts:
        link = alert["annotations"]["runbook"]
        path, _, anchor = link.partition("#")
        assert path == "docs/runbook.md", alert["alert"]
        assert anchor in anchors, f"{alert['alert']}: no section '#{anchor}' in docs/runbook.md"
