"""
Loop Detection Module.

Implements the Repetition Identifier from AutoPentester (arXiv:2510.05605).
Detects and prevents strategy loops using embedding similarity to reduce
wasted steps by up to 90.5%.
"""

from src.loop_detection.repetition_identifier import (
    LoopDetectionResult,
    RepetitionIdentifier,
)

__all__ = ["LoopDetectionResult", "RepetitionIdentifier"]
