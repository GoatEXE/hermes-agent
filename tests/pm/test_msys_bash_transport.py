"""Portable MSYS glob-mode codec contracts, not native execution evidence.

The oracle models quoted/build_argv/globify in Git for Windows dcrt0.cc:
argv0 uses simple quote stripping; quoted later words collapse doubled
backslashes and escaped double quotes before returning literal arguments.
"""

import itertools

import pytest

from pm import shell


def _globbed_arguments(line):
    arguments = []
    position = 0
    while position < len(line):
        assert line[position] == '"'
        position += 1
        word = []
        while line[position] != '"':
            character = line[position]
            if arguments and character == '\\':
                position += 1
                character = line[position]
                assert character in '\\"'
            word.append(character)
            position += 1
        arguments.append(''.join(word))
        position += 1
        if position < len(line):
            assert line[position] == ' '
            position += 1
    return arguments


def test_msys_glob_transport_preserves_literal_arguments_and_environment():
    arguments = [r'C:\Program Files\Git\bin\bash.exe', '--noprofile', '--norc', '-c',
                 'printf \'%s\' \'C:\\Users\\name\\\' "double"\n', '', '雪🙂', '@response-file',
                 '@single\'quote', '@both\'"quotes']
    environment = {'PATH': 'private-bin', 'MSYS': 'winsymlinks:native noglob'}
    original = dict(environment)
    line, child = shell.msys_bash_launch(arguments, environment)
    assert _globbed_arguments(line) == arguments
    assert child['MSYS'].split()[-1] == 'glob'
    assert child['PATH'] == environment['PATH']
    assert environment == original and child is not environment
    assert line.startswith('"' + arguments[0] + '" ')
    # Outer quotes survive until globify, preventing @file insertion entirely.
    assert ' "@response-file" ' in line


@pytest.mark.parametrize(('aliases', 'winning_options'), [
    ({'msys': 'winsymlinks:native noglob'}, 'winsymlinks:native noglob'),
    ({'MsYs': 'error_start noglob'}, 'error_start noglob'),
    ({'MSYS': 'error_start', 'msys': 'winsymlinks:native noglob'},
     'winsymlinks:native noglob'),
    ({'msys': 'winsymlinks:native', 'MsYs': 'noglob', 'MSYS': 'error_start noglob'},
     'error_start noglob'),
])
def test_msys_environment_aliases_use_last_mapping_entry_without_parent_mutation(
    aliases, winning_options,
):
    environment = {'PATH': 'private-bin', **aliases}
    original = dict(environment)

    _, child = shell.msys_bash_launch(['bash.exe', '-c', 'exit 0'], environment)

    assert child == {'PATH': 'private-bin', 'MSYS': winning_options + ' glob'}
    assert environment == original and child is not environment
    child['PATH'] = 'child-only-bin'
    assert environment == original


def test_msys_glob_transport_handles_quote_and_backslash_combinations():
    alphabet = ['a', ' ', '\t', '\r', '\n', '\\', '"', "'", '*', '雪']
    arguments = [''.join(chars) for size in range(4)
                 for chars in itertools.product(alphabet, repeat=size)]
    line, child = shell.msys_bash_launch(['bash.exe', *arguments], {})
    assert child == {'MSYS': 'glob'}
    assert _globbed_arguments(line) == ['bash.exe', *arguments]


@pytest.mark.parametrize('argument', ['bad\0argument', '\0'])
def test_msys_transport_rejects_nul_without_echoing_command(argument):
    with pytest.raises(ValueError, match='^MSYS command argument unavailable\\.$'):
        shell.msys_bash_launch(['bash.exe', '-c', argument], {})


def test_msys_argv_zero_rejects_unrepresentable_quote_without_echoing_path():
    with pytest.raises(ValueError, match='^MSYS executable unavailable\\.$'):
        shell.msys_bash_launch(['bad"path.exe', '-c', 'exit 0'], {})
