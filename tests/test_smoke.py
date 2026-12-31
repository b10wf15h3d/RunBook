"""A quick check that RunBook works: setup.sh runs this and the scope tests. The whole suite takes a few minutes."""
import pytest
from fastapi.testclient import TestClient

from app import registry
from app.main import app
from modules.base import Context


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def test_every_module_loads(client):
    assert not registry.load_errors
    assert len(registry.all_modules()) > 50


def test_every_module_has_working_options(client):
    for module in registry.all_modules():
        options = module.resolve_options({}, allow_missing=True)
        module.confirmation(options)
        if module.target_type == "url":
            assert module.build_command("https://a.test", options, Context())[0]


@pytest.mark.parametrize("path", ["/", "/engagements/new", "/settings", "/backups", "/activity"])
def test_pages_open(client, path):
    assert client.get(path).status_code == 200
