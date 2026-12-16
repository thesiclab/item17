# SPDX-License-Identifier: Apache-2.0
"""Duration policy and the terms authenticated by a Sas touch."""
from dataclasses import dataclass

MIN_MINUTES = 5
DEFAULT_MINUTES = 60
DEFAULT_MAX_MINUTES = 240
MAX_MINUTES = 24 * 60


class DurationError(ValueError):
    def __init__(self, reason, text):
        super().__init__(text)
        self.reason = reason


@dataclass(frozen=True)
class Policy:
    default_minutes: int = DEFAULT_MINUTES
    max_minutes: int = DEFAULT_MAX_MINUTES

    def __post_init__(self):
        if (type(self.default_minutes) is not int or type(self.max_minutes) is not int
                or not MIN_MINUTES <= self.default_minutes <= self.max_minutes <= MAX_MINUTES):
            raise ValueError("expected 5 <= default_minutes <= max_minutes <= 1440")

    def check(self, minutes):
        if type(minutes) is not int:
            raise DurationError("length_invalid", "Sas length must be a whole number of minutes")
        if minutes < MIN_MINUTES:
            raise DurationError("length_below_min", f"Sas length must be at least {MIN_MINUTES} minutes")
        if minutes > self.max_minutes:
            raise DurationError("length_over_max", f"Sas length must not exceed {self.max_minutes} minutes")
        return minutes


@dataclass(frozen=True)
class Terms:
    purpose: str
    minutes: int
    generation: int | None = None

    def __post_init__(self):
        if (type(self.minutes) is not int or not MIN_MINUTES <= self.minutes <= MAX_MINUTES
                or not ((self.purpose == "on" and self.generation is None)
                        or (self.purpose == "renew" and type(self.generation) is int
                            and 0 <= self.generation < 2**64))):
            raise ValueError("invalid Sas lease terms")

    def fields(self):
        return {"purpose": self.purpose, "minutes": self.minutes,
                "generation": None if self.generation is None else f"{self.generation:x}"}

    @classmethod
    def parse(cls, fields):
        if type(fields) is not dict or fields.keys() != {"purpose", "minutes", "generation"}:
            raise ValueError("invalid Sas lease terms")
        generation = fields["generation"]
        if generation is not None:
            if not isinstance(generation, str) or not 1 <= len(generation) <= 16:
                raise ValueError("invalid Sas generation")
            value = int(generation, 16)
            if f"{value:x}" != generation:
                raise ValueError("invalid Sas generation")
            generation = value
        return cls(fields["purpose"], fields["minutes"], generation)
