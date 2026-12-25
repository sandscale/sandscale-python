# Copyright 2026 Neural Inverse
# SPDX-License-Identifier: Apache-2.0
from sandscale._capabilities import open_web_of


def test_open_web_read_as_given() -> None:
    ow = open_web_of({"open_web": {
        "offered": False, "reason": "open_web_disabled", "kill_switch": "cell", "plan": "team",
        "limits": {"mbps": 200, "max_connections": 512, "new_connections_per_second": 10, "daily_cap_bytes": 26843545600},
        "usage": {"reserved_bytes": 5, "reset_at": "2026-12-22T00:00:00Z"},
        "ports": [80, 443], "mail_ports_blocked": [25, 465, 587, 2525]}})
    assert ow is not None and not ow.offered and ow.kill_switch == "cell"
    assert ow.mbps == 200 and ow.max_connections == 512 and ow.new_connections_per_second == 10.0
    assert ow.daily_cap_bytes == 26843545600 and ow.used_bytes_today == 5
    assert ow.ports == [80, 443] and ow.mail_ports_blocked == [25, 465, 587, 2525]


def test_open_web_absent_for_keystone() -> None:
    assert open_web_of({"options": []}) is None


def test_open_web_organization_switch_standing_and_month() -> None:
    ow = open_web_of({"open_web": {
        "offered": False, "reason": "open_web_off_by_organization", "organization_switch": "off", "plan": "pro",
        "requirements": ["a paid plan", 3],
        "usage": {"month_cap_bytes": 53687091200, "month_used_bytes": 1073741824, "month_reset_at": "2027-01-01T00:00:00Z"},
        "ports": [80, 443], "mail_ports_blocked": [25]}})
    assert ow is not None and ow.organization_switch == "off" and ow.reason == "open_web_off_by_organization"
    assert ow.requirements == ["a paid plan"]
    assert ow.monthly_cap_bytes == 53687091200 and ow.used_bytes_this_month == 1073741824
    assert ow.month_resets_at == "2027-01-01T00:00:00Z" and ow.standing is None
