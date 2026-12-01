"""Pytest fixtures shared by all test files."""

import pytest

from tara_generation.item import lookup

import helpers


@pytest.fixture
def bbw_item():
    """The brake-by-wire example item, loaded fresh for each test."""
    return lookup.load_item_definition(helpers.BBW_ITEM)


@pytest.fixture
def ota_item():
    """The OTA/ADAS example item, loaded fresh for each test."""
    return lookup.load_item_definition(helpers.OTA_ITEM)
