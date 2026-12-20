"""Political knowledge domain pack registration."""

from src.areas import extend as _extend

_extend(__name__, __path__)  # modules of a packs checkout (NOESIS_PACKS_DIR)

from src.domains.political.pack import PoliticalDomainPack
from src.domains.registry import register_pack

register_pack(PoliticalDomainPack)

__all__ = ["PoliticalDomainPack"]
