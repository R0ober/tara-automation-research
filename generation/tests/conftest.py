"""Pytest fixtures shared by all test files."""

import pytest

from tara_generation.item.lookup import load_item_definition

from helpers import BBW_ITEM, OTA_ITEM


@pytest.fixture
def bbw_item():
    """The brake-by-wire example item, loaded fresh for each test."""
    return load_item_definition(BBW_ITEM)


@pytest.fixture
def ota_item():
    """The OTA/ADAS example item, loaded fresh for each test."""
    return load_item_definition(OTA_ITEM)
