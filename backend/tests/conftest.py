import os
import sys
import importlib.util
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parent.parent

# `from shared import ...` works like in the Lambda zip
sys.path.insert(0, str(BACKEND))

os.environ.setdefault('AWS_DEFAULT_REGION', 'us-east-1')
os.environ.setdefault('AWS_ACCESS_KEY_ID', 'testing')
os.environ.setdefault('AWS_SECRET_ACCESS_KEY', 'testing')
os.environ.setdefault('AWS_SESSION_TOKEN', 'testing')

COMPACTION_ENV = {
    'ATHENA_DATABASE': 'siem_catalog',
    'ATHENA_TABLE': 'incidents',
    'ATHENA_PARQUET_TABLE': 'incidents_parquet',
    'ATHENA_WORKGROUP': 'siem-workgroup',
    'PROCESSED_BUCKET_NAME': 'processed-bucket',
    'WATERMARK_TABLE': 'api-cache',
    'WATERMARK_KEY': 'compaction#watermark',
}

ANALYTICS_ENV = {
    'INCIDENT_TABLE_NAME': 'incidents-table',
    'CACHE_TABLE_NAME': 'api-cache',
    'ATHENA_DATABASE': 'db',
    'ATHENA_TABLE': 'incidents',
    'ATHENA_PARQUET_TABLE': 'incidents_parquet',
    'ATHENA_WORKGROUP': 'wg',
}


def load_handler(relative_path, name):
    # Every function is called handler.py, so each one is loaded under its own module name
    spec = importlib.util.spec_from_file_location(name, BACKEND / relative_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def compaction(monkeypatch):
    for key, value in COMPACTION_ENV.items():
        monkeypatch.setenv(key, value)
    return load_handler('functions/pipeline/compaction/handler.py', 'compaction_handler')


@pytest.fixture
def analytics(monkeypatch):
    for key, value in ANALYTICS_ENV.items():
        monkeypatch.setenv(key, value)
    return load_handler('functions/api/analytics/handler.py', 'analytics_handler')
