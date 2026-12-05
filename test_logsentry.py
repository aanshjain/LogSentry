from logsentry import detect_brute_force


def create_record(timestamp,ip="192.168.1.50",status="FAILED",username="testuser"):
    return {
        "timestamp":timestamp,
        "username":username,
        "ip":ip,
        "status":status
    }


def test_five_failures_within_two_minutes():
    records=[
        create_record("2026-11-28 10:00:00"),
        create_record("2026-11-28 10:00:20"),
        create_record("2026-11-28 10:00:40"),
        create_record("2026-11-28 10:01:00"),
        create_record("2026-11-28 10:01:20")
    ]

    alerts=detect_brute_force(records)

    assert len(alerts)==1
    assert alerts[0]["ip"]=="192.168.1.50"


def test_five_failures_spread_over_one_hour():
    records=[
        create_record("2026-11-28 10:00:00"),
        create_record("2026-11-28 10:15:00"),
        create_record("2026-11-28 10:30:00"),
        create_record("2026-11-28 10:45:00"),
        create_record("2026-11-28 11:00:00")
    ]

    alerts=detect_brute_force(records)

    assert len(alerts)==0


def test_four_failures_within_two_minutes():
    records=[
        create_record("2026-11-28 10:00:00"),
        create_record("2026-11-28 10:00:20"),
        create_record("2026-11-28 10:00:40"),
        create_record("2026-11-28 10:01:00")
    ]

    alerts=detect_brute_force(records)

    assert len(alerts)==0


def test_successful_logins_are_not_counted():
    records=[
        create_record("2026-11-28 10:00:00",status="SUCCESS"),
        create_record("2026-11-28 10:00:20",status="SUCCESS"),
        create_record("2026-11-28 10:00:40",status="SUCCESS"),
        create_record("2026-11-28 10:01:00",status="SUCCESS"),
        create_record("2026-11-28 10:01:20",status="SUCCESS")
    ]

    alerts=detect_brute_force(records)

    assert len(alerts)==0


def test_different_ips_are_counted_separately():
    records=[
        create_record("2026-11-28 10:00:00",ip="192.168.1.10"),
        create_record("2026-11-28 10:00:20",ip="192.168.1.10"),
        create_record("2026-11-28 10:00:40",ip="192.168.1.10"),
        create_record("2026-11-28 10:01:00",ip="192.168.1.20"),
        create_record("2026-11-28 10:01:20",ip="192.168.1.20")
    ]

    alerts=detect_brute_force(records)

    assert len(alerts)==0


def test_custom_threshold():
    records=[
        create_record("2026-11-28 10:00:00"),
        create_record("2026-11-28 10:00:20"),
        create_record("2026-11-28 10:00:40")
    ]

    alerts=detect_brute_force(records,threshold=3,window_minutes=2)

    assert len(alerts)==1
    assert alerts[0]["count"]==3
