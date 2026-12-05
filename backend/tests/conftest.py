import os
import sys

# Fake credentials and region so boto3 never looks for a real account
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")

# `from shared import ...` works the same way as in the Lambda zip
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
