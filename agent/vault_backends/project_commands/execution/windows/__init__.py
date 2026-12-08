"""Windows foreground commands.

runner owns capture; supervisor owns the creator/event-pump thread; events handles
native lifecycle notifications; abi declares Win64 types; evidence defines proof.
"""

from agent.vault_backends.project_commands.execution.windows.runner import WindowsRunner

__all__ = ["WindowsRunner"]
