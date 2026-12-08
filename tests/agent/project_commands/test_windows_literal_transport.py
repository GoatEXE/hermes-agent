"""Literal launch-plan contracts plus native Git Bash round trips.

Portable launch-plan checks do not emulate Windows. Native tests use the real
executor and remain separate from the unchanged exception/transport RED cases.
"""

from contextlib import nullcontext
import os
import shlex
import sys

import pytest


_LITERAL = [
    '', 'simple', "single'quote", 'double"quote', "both'\"quotes",
    r'C:\Users\name\fault.py', '\\\\', 'trailing\\', 'slash\\"quote',
    'line one\nline two\r\n', '\t spaced ', '雪🙂é', '*?[abc]{one,two}', '@response-file',
    "@single'quote", '@both\'"quotes',
]


def test_secure_launch_plan_pairs_original_argv_with_private_glob_environment(tmp_path):
    from agent.vault_backends.project_commands.execution.windows.supervisor import Supervisor
    from pm.shell import msys_bash_launch

    command = 'printf \'%s\' "C:\\Users\\name\\"; echo "both\'quotes"\n'
    environment = {'PATH': 'private-bin'}
    owner = Supervisor('managed-bash.exe', command, tmp_path, environment)
    assert owner.argv == ['managed-bash.exe', '--noprofile', '--norc', '-c', command]
    assert (owner.command_line, owner.env) == msys_bash_launch(owner.argv, environment)
    assert owner.env is not environment and environment == {'PATH': 'private-bin'}


@pytest.mark.platforms('windows')
@pytest.mark.parametrize('literal', _LITERAL)
def test_windows_literal_roundtrip_and_execution_string_are_exact(tmp_path, literal):
    from agent.vault_backends.project_commands.execution import execute

    command = "builtin printf '%s' " + shlex.quote(literal) + ' > literal-result\n'
    command += 'builtin printf \'%s\' "$BASH_EXECUTION_STRING" > command-result'
    original = dict(os.environ)
    result = execute(command, tmp_path, {}, 20, admission=nullcontext, cancelled=lambda: False)
    assert result['_cleanup_confirmed'] is True
    assert result['exit_code'] == 0 and not result['output_withheld']
    assert not result['timed_out'] and not result['cancelled']
    assert (tmp_path / 'command-result').read_bytes() == command.encode('utf-8')
    # Git for Windows' shell_getc skips raw CR characters while parsing Bash
    # source (MSYS2 bash/0005-bash-4.3-msys2-fix-lineendings.patch). That native
    # language behavior must not be mistaken for transport corruption: the
    # BASH_EXECUTION_STRING comparison above still requires every original byte.
    expected_literal = literal.replace('\r', '').encode('utf-8')
    assert (tmp_path / 'literal-result').read_bytes() == expected_literal
    parent_unchanged = dict(os.environ) == original
    assert parent_unchanged, 'Parent environment changed during native execution.'


@pytest.mark.platforms('windows')
@pytest.mark.parametrize('command', ['@response-file', "@response-'quoted'-file"])
def test_windows_leading_at_command_never_reads_response_file(tmp_path, command):
    from agent.vault_backends.project_commands.execution import execute

    (tmp_path / command[1:]).write_text('builtin printf changed > response-expanded', encoding='utf-8')
    result = execute(command, tmp_path, {}, 20, admission=nullcontext, cancelled=lambda: False)
    assert result['_cleanup_confirmed'] is True
    assert result['exit_code'] == 127 and not result['output_withheld']
    assert not (tmp_path / 'response-expanded').exists()


@pytest.mark.platforms('windows')
def test_windows_transport_keeps_shell_expansion_native_argv_and_stdin_semantics(tmp_path):
    from agent.vault_backends.project_commands.execution import execute

    (tmp_path / 'a.glob').touch()
    (tmp_path / 'b.glob').touch()
    # bash -c keeps the shell as $0 and supplies no positional arguments.
    command = 'case "$0" in *bash|*bash.exe) ;; *) exit 96;; esac; '
    command += '[[ $# == 0 && ! ${1+x} ]] || exit 97; '
    # Quoted wildcard remains literal; shell glob/brace expansion still runs.
    command += "builtin printf '%s\\n' *.glob '*.glob' {left,right}; "
    command += 'if IFS= read -r value; then exit 98; fi; '
    script = 'import sys; print("native-ok" if sys.argv[1:] == ["*.glob", ""] else "native-bad")'
    command += shlex.quote(sys.executable.replace('\\', '/')) + ' -c ' + shlex.quote(script) + " '*.glob' ''"
    result = execute(command, tmp_path, {}, 20, admission=nullcontext, cancelled=lambda: False)
    assert result['_cleanup_confirmed'] is True
    assert result['exit_code'] == 0 and not result['output_withheld']
    assert result['stdout'].replace('\r\n', '\n') == 'a.glob\nb.glob\n*.glob\nleft\nright\nnative-ok\n'
    assert result['stderr'] == ''
