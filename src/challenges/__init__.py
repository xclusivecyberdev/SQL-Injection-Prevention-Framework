"""
DVWA-Style Interactive Challenges Module
Progressive difficulty challenges for learning SQL injection.
"""

from .cli import ChallengesCLI
from .challenge_manager import ChallengeManager, DifficultyLevel

__all__ = ['ChallengesCLI', 'ChallengeManager', 'DifficultyLevel']
