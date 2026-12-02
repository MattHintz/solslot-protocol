"""Immutable matching source coordinates for Testnet11 inventory version 5."""
from chia_rs.sized_bytes import bytes32


def _padded(contract: str) -> bytes32:
    return bytes32(bytes(12) + bytes.fromhex(contract))


USDC_TEST_ASSETS = {
    84532: _padded("036cbd53842c5426634e7929541ec2318f3dcf7e"),
    11155111: _padded("1c7d4b196cb0c7b01d743fbc6116a902379c7238"),
}


def is_sepolia_usdc(artifact) -> bool:
    return (artifact.network == "testnet11" and type(artifact.rail_chain_id) is int
            and artifact.rail_asset_id == USDC_TEST_ASSETS.get(artifact.rail_chain_id)
            and type(artifact.rail_asset_decimals) is int and artifact.rail_asset_decimals == 6)
