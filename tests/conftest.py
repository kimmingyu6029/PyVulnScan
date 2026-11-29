import pytest

from demo.server import running_lab


@pytest.fixture(scope="session")
def lab():
    with running_lab() as base:
        yield base
