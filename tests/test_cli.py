import gzip
import io
import json
import re
import sys
from datetime import UTC, datetime

import pytest

from samples import AUDIT, EVE_JSON, SYSLOG

SYSLOG_1408 = 'Sep  1 14:08:07 host app: x\n'


# --- files and directories

def test_prints_syslog_lines(make_logs, run_logreach):
    logs = make_logs({'syslog': SYSLOG})
    printed, exit_code = run_logreach(logs)
    assert [line.lineno for line in printed] == [1, 2]
    assert exit_code == 0


def test_reads_single_file_even_if_ignored(make_logs, run_logreach):
    logs = make_logs({'syslog.1.xz': SYSLOG})  # .xz is a default ignored extension
    printed, exit_code = run_logreach(logs / 'syslog.1.xz')
    assert [line.lineno for line in printed] == [1, 2]
    assert exit_code == 0


def test_skips_ignored_and_empty_files_without_output(make_logs, ignore_list, run_logreach, capsys):
    logs = make_logs({'syslog': SYSLOG, 'syslog.old': SYSLOG, 'syslog.1.xz': SYSLOG, 'app.conf': SYSLOG,
                      'empty.log': ''})
    ignore_list('\\.old\\Z')  # .xz and .conf are default ignored extensions
    printed, exit_code = run_logreach(logs)
    assert {line.filename for line in printed} == {str(logs / 'syslog')}
    assert exit_code == 0
    assert capsys.readouterr().out == ''


@pytest.mark.parametrize('extensions, read', [
    pytest.param('', {'syslog', 'syslog.1.xz', 'app.conf'}, id='none'),
    pytest.param('.conf', {'syslog', 'syslog.1.xz'}, id='custom'),
    pytest.param(' .conf , xz ', {'syslog'}, id='spaces-and-no-dot'),
])
def test_ignored_extension_option(make_logs, run_logreach, extensions, read):
    logs = make_logs({'syslog': SYSLOG, 'syslog.1.xz': SYSLOG, 'app.conf': SYSLOG})
    printed, _ = run_logreach(logs, '--ignored-extensions', extensions)
    assert {line.filename for line in printed} == {str(logs / name) for name in read}


def test_old_option_spelling_still_works(make_logs, run_logreach):
    logs = make_logs({'syslog': SYSLOG, 'syslog.1.xz': SYSLOG})
    printed, _ = run_logreach(logs, '--ignored-extension', '')
    assert {line.filename for line in printed} == {str(logs / 'syslog'), str(logs / 'syslog.1.xz')}


@pytest.mark.parametrize('extra_args', [(), ('--type', 'syslog')])
def test_skips_empty_file(make_logs, run_logreach, capsys, extra_args):
    logs = make_logs({'empty.log': ''})
    printed, exit_code = run_logreach(logs / 'empty.log', *extra_args)
    assert printed == []
    assert exit_code == 0
    assert capsys.readouterr().out == ''


# --- gzip

def test_reads_gzip_files_in_directories(make_logs, run_logreach):
    logs = make_logs({'syslog.1.gz': gzip.compress(SYSLOG.encode())})
    printed, exit_code = run_logreach(logs)
    assert [(line.filename, line.lineno) for line in printed] == [(str(logs / 'syslog.1.gz'), 1),
                                                                  (str(logs / 'syslog.1.gz'), 2)]
    assert exit_code == 0


def test_check_detects_type_of_gzip_files(make_logs, run_logreach, capsys):
    logs = make_logs({'eve.json.gz': gzip.compress(EVE_JSON.encode()), 'empty.gz': gzip.compress(b''),
                      'misnamed': gzip.compress(SYSLOG.encode())})  # detected by content, not name
    _, exit_code = run_logreach(logs, '--check')
    assert exit_code == 0
    assert sorted(capsys.readouterr().out.splitlines()) == [
        f'{logs / "empty.gz"}: skipped (empty)',
        f'{logs / "eve.json.gz"}: json (timestamp, UTC)',
        f'{logs / "misnamed"}: syslog (UTC)',
    ]


@pytest.mark.parametrize('cut', [pytest.param(lambda data: data[:len(data) // 2], id='truncated'),
                                 pytest.param(lambda data: data[:12] + b'x' * 20 + data[32:], id='corrupt')])
def test_reports_broken_gzip_file_and_goes_on(make_logs, run_logreach, capsys, cut):
    logs = make_logs({'syslog': SYSLOG, 'broken.gz': cut(gzip.compress(SYSLOG.encode() * 500))})
    printed, exit_code = run_logreach(logs)
    assert {line.filename for line in printed} >= {str(logs / 'syslog')}
    assert exit_code == 1
    assert f'{logs / "broken.gz"}: ' in capsys.readouterr().err


# --- choosing the log type

def test_type_applies_to_every_file_in_directory(make_logs, run_logreach):
    # a format detection cannot read, only the given regex can
    web_php = '9/1/26, 1:25:44 PM UTC.519574 web_php[1170].INF [Login successful]\n'
    logs = make_logs({'web_php.log': web_php, 'web_php.log.1': web_php})
    printed, exit_code = run_logreach(logs, '--type', 'syslog',
                                      '--datetime-regex', r'\A(.+?UTC)')
    assert {line.filename for line in printed} == {str(logs / 'web_php.log'), str(logs / 'web_php.log.1')}
    assert exit_code == 0


def test_type_overrides_types_file(make_logs, types_file, run_logreach, capsys):
    logs = make_logs({'syslog': SYSLOG})
    types_file({'logfile_path': str(logs / 'syslog'), 'type': 'audit'})
    run_logreach(logs, '--type', 'syslog', '--check')
    assert capsys.readouterr().out == f'{logs / "syslog"}: syslog (UTC)\n'


@pytest.mark.parametrize('extra_args', [
    pytest.param((), id='detected-type'),
    pytest.param(('--type', 'syslog'), id='given-type'),
])
def test_dayfirst_flag(make_logs, run_logreach, extra_args):
    logs = make_logs({'suricata.log': '1/9/2026 -- 13:25:40 - <Info> x\n'})
    printed, _ = run_logreach(logs, '--dayfirst', '--begin', '2026-09-01', '--end', '2026-09-02', *extra_args)
    assert [line.timestamp for line in printed] == [datetime(2026, 9, 1, 13, 25, 40, tzinfo=UTC)]


def test_require_timestamp_detects_audit(make_logs, run_logreach):
    logs = make_logs({'audit.log': AUDIT})
    printed, _ = run_logreach(logs, '--require-timestamp')
    assert len(printed) == 1


# --- timezones

def test_compares_epochs_with_begin_without_timezone(make_logs, run_logreach):
    # audit epochs carry UTC, --begin has no timezone: used to raise TypeError
    logs = make_logs({'audit.log': AUDIT})
    printed, exit_code = run_logreach(logs / 'audit.log', '--begin', '2026-09-01')
    assert len(printed) == 1
    assert exit_code == 0


def test_compares_naive_lines_with_begin_with_timezone(make_logs, run_logreach):
    logs = make_logs({'syslog': SYSLOG_1408})
    printed, _ = run_logreach(logs, '--begin', '2026-09-01T14:00+00:00')
    assert [line.timestamp for line in printed] == [datetime(2026, 9, 1, 14, 8, 7, tzinfo=UTC)]


@pytest.mark.parametrize('extra_args, printed_lines', [
    pytest.param((), 1, id='utc'),
    # 14:08:07 in Vienna (UTC+2 in September) is 12:08:07 UTC, before --begin
    pytest.param(('--timezone', 'Europe/Vienna'), 0, id='vienna'),
])
def test_timezone_option_applies_to_lines_without_timezone(make_logs, run_logreach, extra_args,
                                                           printed_lines):
    logs = make_logs({'syslog': SYSLOG_1408})
    printed, _ = run_logreach(logs, '--begin', '2026-09-01T13:00+00:00', *extra_args)
    assert len(printed) == printed_lines


def test_timezone_option_applies_to_begin_without_timezone(make_logs, run_logreach):
    # the line is in UTC (audit epoch); --begin 14:00 Vienna is 12:00 UTC
    logs = make_logs({'audit.log': 'type=X msg=audit(1788267600.0:1): x\n'})  # 13:00 UTC
    printed, _ = run_logreach(logs, '--begin', '2026-09-01 14:00',
                              '--timezone', 'Europe/Vienna')
    assert len(printed) == 1


def test_types_file_timezone_overrides_timezone_option(make_logs, types_file, run_logreach):
    logs = make_logs({'syslog': SYSLOG_1408})
    types_file({'logfile_path': str(logs / 'syslog'), 'type': 'syslog', 'timezone': 'Europe/Vienna'})
    printed, _ = run_logreach(logs, '--timezone', 'UTC')
    assert printed[0].timestamp.utcoffset().total_seconds() == 2 * 3600


# --- problems and exit codes

def test_reports_undetectable_file_at_the_end(make_logs, run_logreach, capsys):
    logs = make_logs({'syslog': SYSLOG, 'binary': bytes(range(256))})
    printed, exit_code = run_logreach(logs)
    assert len(printed) == 2  # the syslog file is still printed completely
    assert exit_code == 1
    assert f'Unable to determine logtype for: {logs / "binary"}' in capsys.readouterr().err


@pytest.mark.parametrize('path', [pytest.param('', id='directory'), pytest.param('syslog', id='single-file')])
def test_reports_lines_without_timestamp_at_the_end(make_logs, run_logreach, capsys, path):
    logs = make_logs({'syslog': SYSLOG + '[info] no timestamp here\n'})
    printed, exit_code = run_logreach(logs / path)
    assert len(printed) == 2
    assert exit_code == 1
    assert f'{logs / "syslog"}:3: no timestamp: [info] no timestamp here' in capsys.readouterr().err


def test_json_line_without_key_is_reported_and_reading_goes_on(make_logs, run_logreach, capsys):
    logs = make_logs({'app.json': EVE_JSON + '{"msg": "no time"}\n' + EVE_JSON})
    printed, exit_code = run_logreach(logs)
    assert [line.lineno for line in printed] == [1, 3]
    assert exit_code == 1
    assert f'{logs / "app.json"}:2: no "timestamp" key: {{"msg": "no time"}}' in capsys.readouterr().err


def test_error_in_one_file_does_not_stop_the_run(make_logs, run_logreach, capsys):
    logs = make_logs({'syslog': SYSLOG, 'locked.log': SYSLOG})
    (logs / 'locked.log').chmod(0)
    try:
        printed, exit_code = run_logreach(logs)
    finally:
        (logs / 'locked.log').chmod(0o644)
    assert {line.filename for line in printed} == {str(logs / 'syslog')}
    assert exit_code == 1
    err = capsys.readouterr().err
    assert f'{logs / "locked.log"}: [Errno 13] Permission denied' in err
    assert '1 files with errors' in err


def test_unreadable_file_is_reported(make_logs, run_logreach, capsys):
    logs = make_logs({'syslog': SYSLOG})
    (logs / 'syslog').chmod(0)
    try:
        _, exit_code = run_logreach(logs / 'syslog', '--type', 'syslog')
    finally:
        (logs / 'syslog').chmod(0o644)
    assert exit_code == 1
    assert 'Permission denied' in capsys.readouterr().err


def test_types_file_skips_blank_lines(make_logs, tmp_path, run_logreach, capsys):
    logs = make_logs({'syslog': SYSLOG})
    entry = json.dumps({'logfile_path': str(logs / 'syslog'), 'type': 'syslog', 'timezone': 'Europe/Vienna'})
    (tmp_path / 'logtypes.json').write_text(f'\n{entry}\n\n')
    _, exit_code = run_logreach(logs, '--check')
    assert exit_code == 0
    assert capsys.readouterr().out == f'{logs / "syslog"}: syslog (Europe/Vienna)\n'


@pytest.mark.parametrize('line', ['{"logfile_path": "x",', '{"type": "syslog"}', '["x"]'])
def test_broken_line_in_types_file_is_a_usage_error(tmp_path, run_logreach, capsys, line):
    types = tmp_path / 'logtypes.json'
    types.write_text('{"logfile_path": "a", "type": "syslog"}\n\n' + line + '\n')
    _, exit_code = run_logreach(tmp_path)
    assert exit_code == 2
    assert f'logreach: {types}:3: no JSON object with "logfile_path": {line}' in capsys.readouterr().err


def test_unknown_timezone_in_types_file_is_reported(make_logs, types_file, run_logreach, capsys):
    logs = make_logs({'syslog': SYSLOG_1408})
    types_file({'logfile_path': str(logs / 'syslog'), 'type': 'syslog', 'timezone': 'SomePlace/SomeCity'})
    printed, exit_code = run_logreach(logs)
    assert printed == []
    assert exit_code == 2
    assert "logtypes.json:1: unknown timezone 'SomePlace/SomeCity'" in capsys.readouterr().err


def test_report_shortens_long_lines(make_logs, run_logreach, capsys):
    long_line = 'x' * 300
    logs = make_logs({'syslog': SYSLOG + long_line + '\n'})
    run_logreach(logs)
    assert f'{logs / "syslog"}:3: no timestamp: {"x" * 200}…\n' in capsys.readouterr().err


def test_require_timestamp_stops_at_first_line_without_timestamp(make_logs, run_logreach, capsys):
    lines = SYSLOG.splitlines(keepends=True)
    logs = make_logs({'syslog': lines[0] + 'no timestamp\n' + lines[1]})
    printed, exit_code = run_logreach(logs, '--require-timestamp')
    assert [line.lineno for line in printed] == [1]
    assert exit_code == 1
    assert f'{logs / "syslog"}: line 2: no timestamp' in capsys.readouterr().err


def test_lists_only_max_problems_and_counts_the_rest(make_logs, run_logreach, capsys):
    logs = make_logs({f'notes{i}.txt': 'no timestamp\n' for i in range(3)})
    _, exit_code = run_logreach(logs, '--max-problems', '1')
    err = capsys.readouterr().err
    assert exit_code == 1
    assert err.count('Unable to determine logtype') == 1
    assert '... and 2 more (see --max-problems)' in err
    assert '0 lines without timestamp, 3 undetermined files' in err


@pytest.mark.parametrize('extra_args', [(), ('--fail-fast',), ('--check', '--grep', 'x')])
def test_quiet_lists_no_problems_but_exits_with_1(make_logs, run_logreach, capsys, extra_args):
    logs = make_logs({'syslog': SYSLOG + 'no timestamp\n', 'notes.txt': 'no timestamp\n'})
    printed, exit_code = run_logreach(logs, '-q', *extra_args)
    assert exit_code == 1
    assert capsys.readouterr().err == ''


def test_quiet_with_interactive_is_a_usage_error(run_logreach, tmp_path, capsys):
    _, exit_code = run_logreach(tmp_path, '--check', '-i', '-q')
    assert exit_code == 2
    assert '--interactive cannot be combined with --quiet' in capsys.readouterr().err


def test_fail_fast_stops_at_first_undetermined_file(make_logs, run_logreach, capsys):
    logs = make_logs({f'notes{i}.txt': 'no timestamp\n' for i in range(3)})
    _, exit_code = run_logreach(logs, '--fail-fast')
    assert exit_code == 1
    assert capsys.readouterr().err.count('Unable to determine logtype') == 1


def test_fail_fast_stops_within_a_file(make_logs, run_logreach, capsys):
    lines = SYSLOG.splitlines(keepends=True)
    logs = make_logs({'syslog': lines[0] + 'no timestamp\n' + lines[1]})
    printed, exit_code = run_logreach(logs, '--fail-fast')
    assert [line.lineno for line in printed] == [1]  # line 3 is never printed
    assert exit_code == 1
    assert ':2: no timestamp: no timestamp' in capsys.readouterr().err


# --- --grep

@pytest.mark.parametrize('extra_args, linenos', [
    pytest.param(('--grep', 'Session 17'), [2], id='one'),
    pytest.param(('--grep', 'Session 17', '--grep', r'Session 1\d of'), [1, 2], id='any-of-several'),
    pytest.param(('--grep', 'session 17'), [], id='case-sensitive'),
    pytest.param(('--grep', 'session 17', '--ignore-case'), [2], id='ignore-case'),
    pytest.param(('--grep', 'Session', '--begin', '2026-09-01 14:08:30'), [2], id='within-time-window'),
    pytest.param(('--grep-exclude', 'Session 17'), [1], id='exclude'),
    pytest.param(('--grep-exclude', '16', '--grep-exclude', '17'), [], id='exclude-any-of-several'),
    pytest.param(('--grep', 'Session', '--grep-exclude', 'session 16',
                 '--ignore-case'), [2], id='grep-and-exclude'),
])
def test_grep_prints_only_matching_lines(make_logs, run_logreach, extra_args, linenos):
    logs = make_logs({'syslog': SYSLOG})
    printed, exit_code = run_logreach(logs, *extra_args)
    assert [line.lineno for line in printed] == linenos
    assert exit_code == 0


# --- --check

def test_plain_prints_one_line_per_logline(make_logs, run_logreach, capsys):
    logs = make_logs({'syslog': SYSLOG_1408 + 'Sep  1 14:09:00 host app: \x1b[31mred\tok\n'})
    printed, exit_code = run_logreach(logs / 'syslog', '--plain', '--begin', '2026-09-01')
    assert printed == []  # not the repr
    assert exit_code == 0
    assert capsys.readouterr().out == (
        f'2026-09-01T14:08:07+00:00 {logs / "syslog"}:1:Sep  1 14:08:07 host app: x\n'
        f'2026-09-01T14:09:00+00:00 {logs / "syslog"}:2:Sep  1 14:09:00 host app: \x1b[31mred\tok\n')


def test_plain_prints_timestamps_in_utc(make_logs, run_logreach, capsys):
    logs = make_logs({'syslog': SYSLOG_1408})
    run_logreach(logs, '--plain', '--timezone', 'Europe/Vienna', '--begin', '2026-01-01')
    assert capsys.readouterr().out.startswith('2026-09-01T12:08:07+00:00 ')  # 14:08 in Vienna, summer time


def test_multiline_prints_trace_with_its_line_and_exits_clean(make_logs, run_logreach, capsys):
    logs = make_logs({'syslog': SYSLOG_1408 + '  at Foo\n  at Bar\n'})
    printed, exit_code = run_logreach(logs / 'syslog', '--multiline')
    assert [(line.lineno, line.raw) for line in printed] == [(1, SYSLOG_1408 + '  at Foo\n  at Bar\n')]
    assert exit_code == 0  # the trace lines are no problems
    run_logreach(logs / 'syslog', '--multiline', '--plain')
    assert capsys.readouterr().out.endswith(':1:Sep  1 14:08:07 host app: x\\n  at Foo\\n  at Bar\n')


def test_check_shows_types_instead_of_lines(make_logs, run_logreach, capsys):
    logs = make_logs({'syslog': SYSLOG, 'eve.json': EVE_JSON})
    printed, exit_code = run_logreach(logs, '--check')
    assert printed == []
    assert exit_code == 0
    assert sorted(capsys.readouterr().out.splitlines()) == [
        f'{logs / "eve.json"}: json (timestamp, UTC)',
        f'{logs / "syslog"}: syslog (UTC)',
    ]


def test_check_shows_timezone_of_each_file(make_logs, types_file, run_logreach, capsys):
    logs = make_logs({'syslog': SYSLOG_1408, 'local.log': SYSLOG_1408})
    types_file({'logfile_path': str(logs / 'local.log'), 'type': 'syslog', 'timezone': 'Europe/Vienna'})
    run_logreach(logs, '--check', '--timezone', 'America/New_York')
    assert sorted(capsys.readouterr().out.splitlines()) == [
        f'{logs / "local.log"}: syslog (Europe/Vienna)',
        f'{logs / "syslog"}: syslog (America/New_York)',
    ]


def test_check_shows_why_files_are_skipped(make_logs, ignore_list, run_logreach, capsys):
    logs = make_logs({'syslog': SYSLOG, 'empty.log': '', 'syslog.1.xz': SYSLOG, 'README': 'x\n'})
    ignores = ignore_list('README\\Z')
    printed, exit_code = run_logreach(logs, '--check')
    assert printed == []
    assert exit_code == 0  # skipped files are no problems
    assert sorted(capsys.readouterr().out.splitlines()) == sorted([
        f'{logs / "README"}: skipped (ignored: {ignores} pattern README\\Z)',
        f'{logs / "empty.log"}: skipped (empty)',
        f'{logs / "syslog"}: syslog (UTC)',
        f'{logs / "syslog.1.xz"}: skipped (ignored: extension .xz)',
    ])


# --- usage errors

def test_missing_path_is_a_usage_error(run_logreach, tmp_path, capsys):
    _, exit_code = run_logreach(tmp_path / 'missing')
    assert exit_code == 2
    assert 'missing does not exist' in capsys.readouterr().err


@pytest.mark.parametrize('option', ['--datetime-key', '--datetime-regex', '--datetimekey', '--datetimeregex'])
def test_type_options_require_type(run_logreach, tmp_path, capsys, option):
    _, exit_code = run_logreach(tmp_path, option, 'x')
    assert exit_code == 2
    assert '--datetime-key and --datetime-regex require --type' in capsys.readouterr().err


def test_json_without_datetimekey_is_a_usage_error(run_logreach, tmp_path, capsys):
    _, exit_code = run_logreach(tmp_path / 'app.json', '--type', 'json')
    assert exit_code == 2
    assert '--type json requires --datetime-key' in capsys.readouterr().err


def test_invalid_datetimeregex_is_a_usage_error(run_logreach, tmp_path, capsys):
    _, exit_code = run_logreach(tmp_path, '--type', 'syslog', '--datetime-regex', 'a(')
    assert exit_code == 2
    assert "invalid --datetime-regex regex 'a('" in capsys.readouterr().err


def test_invalid_grep_exclude_regex_is_a_usage_error(run_logreach, tmp_path, capsys):
    _, exit_code = run_logreach(tmp_path, '--grep-exclude', 'a(')
    assert exit_code == 2
    assert "invalid --grep-exclude regex 'a('" in capsys.readouterr().err


def test_invalid_grep_regex_is_a_usage_error(run_logreach, tmp_path, capsys):
    _, exit_code = run_logreach(tmp_path, '--grep', 'a(')
    assert exit_code == 2
    assert "invalid --grep regex 'a('" in capsys.readouterr().err


def test_unknown_timezone_is_a_usage_error(run_logreach, tmp_path, capsys):
    _, exit_code = run_logreach(tmp_path, '--timezone', 'SomePlace/SomeCity')
    assert exit_code == 2
    assert 'unknown timezone: SomePlace/SomeCity' in capsys.readouterr().err


# --- --check --interactive

WEB_PHP = '9/1/26, 1:25:44 PM UTC.519574 web_php[1170].INF [Login successful]\n'  # not detected
JSON_UNKNOWN_KEY = '{"when": "2026-09-01 14:00", "msg": "x"}\n'  # no known key, no seconds for syslog


@pytest.fixture
def answers(monkeypatch):
    """Calling answers(*lines) types the lines into the prompts of a terminal;
    after the last line, input is closed."""

    def type_in(*lines: str) -> None:
        stdin = io.StringIO(''.join(line + '\n' for line in lines))
        stdin.isatty = lambda: True
        monkeypatch.setattr(sys, 'stdin', stdin)
    return type_in


@pytest.mark.parametrize('name, content, typed, shown, saved', [
    pytest.param('web_php.log', WEB_PHP,
                 ('edit', 'syslog', r'\A(.+?UTC)', '', 'y'),  # no startregex
                 r'custom regex \A(.+?UTC) (UTC)',
                 {'type': 'syslog', 'datetimeregex': r'\A(.+?UTC)'}, id='regex'),
    pytest.param('web_php.log', WEB_PHP + '  at Foo\n',
                 ('edit', 'syslog', r'\A(.+?UTC)', 'a(', r'\d', 'y'),  # invalid startregex: ask again
                 r'custom regex \A(.+?UTC) (UTC)',
                 {'type': 'syslog', 'datetimeregex': r'\A(.+?UTC)', 'startregex': r'\d'}, id='startregex'),
    pytest.param('app.json', JSON_UNKNOWN_KEY,
                 # unknown timezone: ask again
                 ('edit', 'json', 'when', '', 'Place/City', 'Europe/Vienna', 'y'),
                 'json (when, Europe/Vienna)',
                 {'type': 'json', 'datetimekey': 'when', 'timezone': 'Europe/Vienna'}, id='json-timezone'),
])
def test_interactive_saves_answer_and_uses_it(make_logs, run_logreach, answers, tmp_path, capsys,
                                              name, content, typed, shown, saved):
    path = make_logs({name: content}) / name
    answers(*typed)
    _, exit_code = run_logreach(path.parent, '--check', '-i')
    assert exit_code == 0
    assert capsys.readouterr().out == f'{path}: {shown}\n'
    assert json.loads((tmp_path / 'logtypes.json').read_text()) == {'logfile_path': str(path), **saved}


def test_interactive_asks_again_until_the_answer_reads_timestamps(make_logs, run_logreach, answers, tmp_path):
    logs = make_logs({'web_php.log': WEB_PHP})
    answers('edit', 'syslog', 'a(',  # invalid regex
            'edit', 'syslog', r'\A.+UTC',  # no group
            'edit', 'json',  # not json
            'edit', 'syslog', r'\A(nomatch)', '',  # no timestamp found
            'edit', 'syslog', r'\A(.+?UTC)', '', 'n',  # not saved
            'edit', 'syslog', r'\A(.+?UTC)', '', 'y')
    _, exit_code = run_logreach(logs, '--check', '-i')
    assert exit_code == 0
    assert len((tmp_path / 'logtypes.json').read_text().splitlines()) == 1


def test_interactive_ignore_adds_path_to_ignore_list(make_logs, ignore_list, run_logreach, answers, capsys):
    path = make_logs({'web_php.log': WEB_PHP}) / 'web_php.log'
    ignores = ignore_list('README\\Z')
    answers('ignore')
    _, exit_code = run_logreach(path.parent, '--check', '-i')
    assert exit_code == 0
    pattern = re.escape(str(path)) + r'\Z'
    assert capsys.readouterr().out == f'{path}: skipped (ignored: {ignores} pattern {pattern})\n'
    assert ignores.read_text() == f'README\\Z\n{pattern}\n'


@pytest.mark.parametrize('typed', [pytest.param(('skip',), id='skip'), pytest.param((), id='input-closed')])
def test_interactive_skip_keeps_the_file_undetermined(make_logs, run_logreach, answers, tmp_path, capsys,
                                                      typed):
    path = make_logs({'web_php.log': WEB_PHP}) / 'web_php.log'
    answers(*typed)
    _, exit_code = run_logreach(path.parent, '--check', '-i')
    assert exit_code == 1
    assert f'Unable to determine logtype for: {path}' in capsys.readouterr().err
    assert (tmp_path / 'logtypes.json').read_text() == ''
