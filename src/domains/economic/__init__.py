"""Economic knowledge domain-pack registration."""

from src.areas import extend as _extend

_extend(__name__, __path__)  # modules of a packs checkout (NOESIS_PACKS_DIR)

from src.domains.economic.pack import EconomicsDomainPack
from src.domains.registry import register_pack

register_pack(EconomicsDomainPack)

__all__ = ["EconomicsDomainPack"]
