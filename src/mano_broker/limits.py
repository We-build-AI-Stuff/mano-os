"""Trusted per-capability ceilings; desktop requests disclose their exact budget."""

from dataclasses import dataclass

from mano_desktop.protocol import BROWSER_PIDS_MAX, PIDS_MAX

from .state import Denied


@dataclass(frozen=True)
class Limits:
    memory_bytes: int = 128 * 1024**2
    pids: int = 24
    cpu_percent: int = 20

    def body(self):
        return dict(memory_bytes=self.memory_bytes, pids=self.pids, cpu_percent=self.cpu_percent)

    @classmethod
    def parse(cls, value):
        ceilings = cls().body()
        if (not isinstance(value, dict) or set(value) != set(ceilings)
                or any(type(value[k]) is not int or not 1 <= value[k] <= maximum
                       for k, maximum in ceilings.items())):
            raise Denied("Invalid bounded kernel limits")
        return cls(**value)

    @classmethod
    def approved(cls, budget):
        ceilings = cls().body()
        if any(type(budget.get(k)) is not int or budget[k] <= 0 for k in ceilings):
            raise Denied("Invalid approved resource budget")
        return cls.parse({k: min(budget[k], maximum) for k, maximum in ceilings.items()})


@dataclass(frozen=True)
class DesktopLimits(Limits):
    """Separate ceiling selected only by the exact desktop capability."""

    memory_bytes: int = 512 * 1024**2
    pids: int = PIDS_MAX
    cpu_percent: int = 50


@dataclass(frozen=True)
class BrowserDesktopLimits(DesktopLimits):
    """Extra thread capacity for Chrome's multiprocess desktop."""

    pids: int = BROWSER_PIDS_MAX


def limit_type(capability, args=None):
    from .protocol import Capability

    if capability != Capability.DESKTOP:
        return Limits
    return BrowserDesktopLimits if args is not None and 'browser_path' in args else DesktopLimits


def approved_limits(request, budget):
    import json

    from .protocol import Capability

    args = json.loads(request.args_json) if request.capability == Capability.DESKTOP else None
    limits = limit_type(request.capability, args).approved(budget)
    if request.capability == Capability.DESKTOP:
        if any(args[key] != value for key, value in limits.body().items()):
            raise Denied("Desktop resources must match the approved visible budget")
    return limits
