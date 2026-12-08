"""One-shot secret execution facade.

orchestrator owns delivery lifetime and filtering; base defines the runner
contract; posix and windows own their native process/capture lifecycle.
This is explicit host execution, not a sandbox or credential containment.
"""

from agent.vault_backends.project_commands.execution.orchestrator import execute

__all__ = ["execute"]
