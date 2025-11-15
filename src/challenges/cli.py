"""
Interactive CLI for SQL Injection Challenges
"""

import sys
from .challenge_manager import ChallengeManager, DifficultyLevel


class ChallengesCLI:
    """Interactive command-line interface for challenges."""

    def __init__(self):
        self.manager = ChallengeManager()
        self.current_challenge = None

    def run(self):
        """Run the interactive CLI."""
        print("\n" + "="*70)
        print("SQL INJECTION CHALLENGES - Interactive Learning")
        print("="*70)

        while True:
            self._show_menu()
            choice = input("\nChoice: ").strip()

            if choice == '1':
                self._list_challenges()
            elif choice == '2':
                self._start_challenge()
            elif choice == '3':
                self._show_hints()
            elif choice == '4':
                self._show_solution()
            elif choice == '5':
                self._show_progress()
            elif choice == '6':
                print("\nGoodbye! Keep practicing secure coding!")
                break
            else:
                print("\nInvalid choice. Please try again.")

    def _show_menu(self):
        """Display main menu."""
        print("\n" + "-"*70)
        print("MAIN MENU")
        print("-"*70)
        print("1. List all challenges")
        print("2. Start a challenge")
        print("3. Show hints (current challenge)")
        print("4. Show solution (current challenge)")
        print("5. Show progress")
        print("6. Exit")

    def _list_challenges(self):
        """List all challenges."""
        print("\n" + "="*70)
        print("AVAILABLE CHALLENGES")
        print("="*70)

        for difficulty in DifficultyLevel:
            challenges = self.manager.get_challenges_by_difficulty(difficulty)

            if challenges:
                print(f"\n[{difficulty.value.upper()}]")
                print("-" * 70)

                for challenge in challenges:
                    status = "✓" if challenge.completed else " "
                    print(f"  [{status}] {challenge.id}: {challenge.title}")

    def _start_challenge(self):
        """Start a specific challenge."""
        challenge_id = input("\nEnter challenge ID: ").strip()
        challenge = self.manager.get_challenge(challenge_id)

        if not challenge:
            print(f"\nChallenge '{challenge_id}' not found.")
            return

        self.current_challenge = challenge

        print("\n" + "="*70)
        print(f"CHALLENGE: {challenge.title}")
        print(f"Difficulty: {challenge.difficulty.value.upper()}")
        print("="*70)
        print(challenge.description)
        print("\n" + "-"*70)
        print("VULNERABLE CODE:")
        print("-"*70)
        print(challenge.vulnerable_code)
        print("\n" + "-"*70)
        print("\nWhat will you try? (Type 'hints' for help, 'solution' to see answer)")

    def _show_hints(self):
        """Show hints for current challenge."""
        if not self.current_challenge:
            print("\nNo challenge selected. Use option 2 to start a challenge.")
            return

        print("\n" + "="*70)
        print("HINTS")
        print("="*70)

        for i, hint in enumerate(self.current_challenge.hints, 1):
            show = input(f"\nShow hint {i}/{len(self.current_challenge.hints)}? (y/n): ")
            if show.lower() == 'y':
                print(f"Hint {i}: {hint}")
            else:
                break

    def _show_solution(self):
        """Show solution for current challenge."""
        if not self.current_challenge:
            print("\nNo challenge selected. Use option 2 to start a challenge.")
            return

        confirm = input("\nAre you sure you want to see the solution? (y/n): ")
        if confirm.lower() != 'y':
            return

        print("\n" + "="*70)
        print("SOLUTION")
        print("="*70)
        print(self.current_challenge.solution)
        print("\n" + "-"*70)
        print("SECURE CODE:")
        print("-"*70)
        print(self.current_challenge.secure_code)

        mark = input("\nMark this challenge as completed? (y/n): ")
        if mark.lower() == 'y':
            self.manager.mark_completed(self.current_challenge.id)
            print("✓ Challenge marked as completed!")

    def _show_progress(self):
        """Show overall progress."""
        progress = self.manager.get_progress()

        print("\n" + "="*70)
        print("YOUR PROGRESS")
        print("="*70)
        print(f"\nCompleted: {progress['completed']}/{progress['total']} challenges")
        print(f"Percentage: {progress['percentage']:.1f}%")

        # Progress by difficulty
        for difficulty in DifficultyLevel:
            challenges = self.manager.get_challenges_by_difficulty(difficulty)
            completed = sum(1 for c in challenges if c.completed)
            total = len(challenges)

            print(f"\n{difficulty.value.upper()}: {completed}/{total}")


def main():
    """Main entry point."""
    cli = ChallengesCLI()
    cli.run()


if __name__ == "__main__":
    main()
