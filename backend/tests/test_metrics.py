import json

from shared import metrics


def test_emit_error_prints_one_emf_line(capsys):
    metrics.emit_error("detection")

    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) == 1

    record = json.loads(lines[0])
    assert record["Function"] == "detection"
    assert record["PipelineErrors"] == 1

    directive = record["_aws"]["CloudWatchMetrics"][0]
    assert directive["Namespace"] == "SIEMLite"
    assert directive["Dimensions"] == [["Function"]]
    assert directive["Metrics"] == [{"Name": "PipelineErrors", "Unit": "Count"}]
    # EMF needs a timestamp in epoch milliseconds
    assert record["_aws"]["Timestamp"] > 10**12


def test_each_function_gets_its_own_dimension_value(capsys):
    metrics.emit_error("baseline_updater")
    assert json.loads(capsys.readouterr().out)["Function"] == "baseline_updater"
