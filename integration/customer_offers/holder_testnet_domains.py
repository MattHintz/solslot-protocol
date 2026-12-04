"""Run customer fixtures with the actual protocol-wide Testnet11 signature domains."""
import pytest
from chia.consensus.default_constants import DEFAULT_CONSTANTS
from solslot_api import protocol_admission

@pytest.fixture(autouse=True)
def testnet11_simulator_constants(monkeypatch):
    """Start genesis on the wallet network. Never relabel a signature produced for another chain."""
    from importlib.resources import files
    import yaml
    from chia.consensus.constants import replace_str_to_bytes
    from tests import test_generation_governance_native as gov
    from tests import test_generation_primary_batch_native as batch
    from tests import test_generation_verified_deed_transfer_native as receiver
    network = yaml.safe_load(files("chia.util").joinpath("initial-config.yaml").read_text())["network_overrides"]["constants"]["testnet11"]
    constants = replace_str_to_bytes(DEFAULT_CONSTANTS, **network)
    assert constants.AGG_SIG_ME_ADDITIONAL_DATA == protocol_admission.AGG_SIG_ME_DATA["testnet11"]
    assert constants.AGG_SIG_ME_ADDITIONAL_DATA != DEFAULT_CONSTANTS.AGG_SIG_ME_ADDITIONAL_DATA
    for fixture_module in (gov, batch, receiver):
        monkeypatch.setattr(fixture_module, "DEFAULT_CONSTANTS", constants)
    return constants
