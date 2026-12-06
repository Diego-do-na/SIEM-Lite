import json
import time


def emit_error(function_name):
    # CloudWatch Embedded Metric Format: Lambda parses this log line into a custom metric,
    # with no API call and no extra IAM permission. The handlers swallow their errors on
    # purpose (a retry would double-count scores), so the built-in Errors metric never fires
    print(json.dumps({
        "_aws": {
            "Timestamp": int(time.time() * 1000),
            "CloudWatchMetrics": [{
                "Namespace": "SIEMLite",
                "Dimensions": [["Function"]],
                "Metrics": [{"Name": "PipelineErrors", "Unit": "Count"}]
            }]
        },
        "Function": function_name,
        "PipelineErrors": 1
    }))
