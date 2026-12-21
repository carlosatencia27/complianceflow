from complianceflow.metrics import compute, passed


def test_metrics_pass():
    m = compute()
    assert passed(m), m
    assert (m["tp"], m["fp"], m["fn"]) == (22, 0, 0) and m["single_gap_ok"] == 22 and m["fail_closed"]
