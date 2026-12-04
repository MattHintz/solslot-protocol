"""Six-decimal stablecoins accepted by a newly issued Mainnet inventory V6 deed."""
from chia_rs.sized_bytes import bytes32


MAINNET_STABLECOINS = frozenset({
    (1, bytes32.from_hexstr("000000000000000000000000a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48")),  # USDC
    (1, bytes32.from_hexstr("000000000000000000000000dac17f958d2ee523a2206206994597c13d831ec7")),  # USDT
    (8453, bytes32.from_hexstr("000000000000000000000000833589fcd6edb6e08f4c7c32d4f71b54bda02913")),  # USDC
    (8453, bytes32.from_hexstr("000000000000000000000000fde4c96c8593536e31f229ea8f37b2ada2699bb2")),  # USDT
})


def is_mainnet_stablecoin(artifact) -> bool:
    return (
        artifact.network == "mainnet"
        and type(artifact.rail_chain_id) is int
        and type(artifact.rail_asset_decimals) is int
        and artifact.rail_asset_decimals == 6
        and (artifact.rail_chain_id, artifact.rail_asset_id) in MAINNET_STABLECOINS
    )
