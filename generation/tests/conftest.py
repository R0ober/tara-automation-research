"""Pytest fixtures shared by all test files."""

from unittest.mock import patch

import fake_minerva
import pytest

from generation.launcher import minerva, pipeline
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


@pytest.fixture
def fake(tmp_path):
    """Replaces Minerva with a fake. Call it with final job states, for example ``fake(scenarios="TIMEOUT")``."""
    image = tmp_path / "client.sif"
    image.write_bytes(b"image")
    catalog = tmp_path / "mitre_attack.db"
    catalog.write_bytes(b"catalog")

    def start(**final_states):
        cluster = fake_minerva.FakeMinerva(tmp_path / "remote", final_states)
        patches = [
            patch.object(minerva, "IMAGE", image),
            patch.object(pipeline, "MITRE_CATALOG", catalog),
            patch.object(minerva, "submit_job", cluster.submit_job),
            patch.object(minerva, "wait_for_job", cluster.wait_for_job),
            patch.object(minerva, "scp_download", cluster.scp_download),
        ]
        for active in patches:
            active.start()
        return cluster

    yield start
    patch.stopall()
