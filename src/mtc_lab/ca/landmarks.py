"""Append-only MTC landmark sequences, allocation, and landmark subtrees."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from mtc_lab.ca.subtrees import Subtree, create_subtree

_MAX_LOG_SIZE = (1 << 48) - 1
_MAX_U64 = (1 << 64) - 1


@dataclass(frozen=True, slots=True)
class Landmark:
    """One immutable landmark sequence element; expiry is Unix seconds."""

    number: int
    tree_size: int
    expiration_time: int

    def __post_init__(self) -> None:
        for field, value, maximum in (
            ("number", self.number, _MAX_U64),
            ("tree_size", self.tree_size, _MAX_LOG_SIZE),
            ("expiration_time", self.expiration_time, _MAX_U64),
        ):
            if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= maximum:
                raise ValueError(f"{field} is outside its supported non-negative integer range")
        if self.number == 0 and (self.tree_size != 0 or self.expiration_time != 0):
            raise ValueError("landmark zero must have tree size and expiration equal to zero")


class LandmarkSequence:
    """In-memory append-only sequence with consecutive numbering and monotonic fields."""

    def __init__(self, landmarks: Iterable[Landmark] = (Landmark(0, 0, 0),)) -> None:
        values = tuple(landmarks)
        if not values:
            raise ValueError("landmark sequence must begin with landmark zero")
        if any(not isinstance(item, Landmark) for item in values):
            raise TypeError("landmarks must contain Landmark values")
        self._validate(values)
        self._landmarks = values

    @staticmethod
    def _validate(values: tuple[Landmark, ...]) -> None:
        if values[0] != Landmark(0, 0, 0):
            raise ValueError("landmark sequence must begin with the required zero landmark")
        for previous, current in zip(values, values[1:]):
            if current.number != previous.number + 1:
                raise ValueError("landmark numbers must be consecutive")
            if current.tree_size <= previous.tree_size:
                raise ValueError("each landmark tree size must strictly increase")
            if current.expiration_time < previous.expiration_time:
                raise ValueError("landmark expiration times must not decrease")

    @property
    def landmarks(self) -> tuple[Landmark, ...]:
        """Return the immutable ordered landmark snapshot."""
        return self._landmarks

    @property
    def latest(self) -> Landmark:
        return self._landmarks[-1]

    def append(self, landmark: Landmark) -> None:
        """Append a valid next landmark without changing earlier values."""
        if not isinstance(landmark, Landmark):
            raise TypeError("landmark must be a Landmark")
        new_values = (*self._landmarks, landmark)
        self._validate(new_values)
        self._landmarks = new_values

    def get(self, number: int) -> Landmark:
        if not isinstance(number, int) or isinstance(number, bool):
            raise TypeError("landmark number must be an integer")
        if number < 0 or number >= len(self._landmarks):
            raise KeyError("landmark number is not present")
        landmark = self._landmarks[number]
        if landmark.number != number:
            raise KeyError("landmark number is not present")
        return landmark


def find_subtree_intervals(start: int, end: int) -> tuple[tuple[int, int], tuple[int, int]]:
    """Return the exact pair specified by draft-09 Section 4.5.1."""
    if (
        not isinstance(start, int)
        or isinstance(start, bool)
        or not isinstance(end, int)
        or isinstance(end, bool)
        or not 0 <= start <= end <= _MAX_LOG_SIZE
    ):
        raise ValueError("interval must satisfy 0 <= start <= end within the log range")
    if end - start <= 1:
        return (start, end), (end, end)
    last = end - 1
    split = (start ^ last).bit_length() - 1
    mask = (1 << split) - 1
    mid = last & ~mask
    left_split = (~start & mask).bit_length()
    left_start = start & ~((1 << left_split) - 1)
    return (left_start, mid), (mid, end)


def derive_landmark_subtrees(
    entries: Iterable[bytes],
    log_origin: bytes,
    landmark: Landmark,
    previous_landmark: Landmark | None = None,
) -> tuple[Subtree, Subtree]:
    """Hash the two RFC 9162 subtrees covering a landmark's allocation interval."""
    if not isinstance(landmark, Landmark):
        raise TypeError("landmark must be a Landmark")
    values = tuple(entries)
    if any(not isinstance(entry, bytes) for entry in values):
        raise TypeError("entries must contain bytes")
    if landmark.tree_size > len(values):
        raise ValueError("landmark tree size exceeds the supplied log entries")
    prefix = values[: landmark.tree_size]
    if landmark.number == 0:
        if previous_landmark is not None:
            raise ValueError("landmark zero must not have a previous landmark")
        empty_left = create_subtree((), log_origin, 0, 0)
        empty_right = create_subtree((), log_origin, 0, 0)
        return empty_left, empty_right
    if not isinstance(previous_landmark, Landmark):
        raise ValueError("a nonzero landmark requires its immediately previous landmark")
    if (
        previous_landmark.number + 1 != landmark.number
        or previous_landmark.tree_size >= landmark.tree_size
        or previous_landmark.tree_size > len(prefix)
    ):
        raise ValueError("previous landmark does not precede this landmark")
    intervals = find_subtree_intervals(previous_landmark.tree_size, landmark.tree_size)
    return tuple(create_subtree(prefix, log_origin, start, end) for start, end in intervals)  # type: ignore[return-value]


class LandmarkAllocator:
    """Time-bucketed allocator following the recommended §6.4.2 procedure."""

    def __init__(
        self,
        sequence: LandmarkSequence,
        *,
        maximum_certificate_lifetime: int,
        time_between_landmarks: int,
    ) -> None:
        if not isinstance(sequence, LandmarkSequence):
            raise TypeError("sequence must be a LandmarkSequence")
        for name, value in (
            ("maximum_certificate_lifetime", maximum_certificate_lifetime),
            ("time_between_landmarks", time_between_landmarks),
        ):
            if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                raise ValueError(f"{name} must be a positive integer number of seconds")
        self.sequence = sequence
        self.maximum_certificate_lifetime = maximum_certificate_lifetime
        self.time_between_landmarks = time_between_landmarks
        self._last_interval: int | None = None

    def allocate(self, current_tree_size: int, *, now: int) -> Landmark | None:
        """Append one landmark in a time bucket, or return None when not due."""
        if (
            not isinstance(current_tree_size, int)
            or isinstance(current_tree_size, bool)
            or not 0 <= current_tree_size <= _MAX_LOG_SIZE
        ):
            raise ValueError("current_tree_size is outside the supported log range")
        if not isinstance(now, int) or isinstance(now, bool) or now < 0:
            raise ValueError("now must be a non-negative Unix timestamp")
        interval = now // self.time_between_landmarks
        if self._last_interval is not None and interval < self._last_interval:
            raise ValueError("allocator time cannot move backwards")
        if interval == self._last_interval:
            return None
        if current_tree_size == self.sequence.latest.tree_size:
            self._last_interval = interval
            return None
        if current_tree_size < self.sequence.latest.tree_size:
            raise ValueError("current tree size cannot roll back behind the latest landmark")
        landmark = Landmark(
            self.sequence.latest.number + 1,
            current_tree_size,
            now + self.maximum_certificate_lifetime,
        )
        self.sequence.append(landmark)
        self._last_interval = interval
        return landmark
