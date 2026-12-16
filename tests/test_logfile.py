import re
from datetime import datetime

import pytest

from logreach.logfile import MAX_KEPT_UNPARSED, MAX_RECORD_CHARS, Logfile, config_factory
from logreach.schemas.logfileconfig import LogType, TimestampRegex


def at(time):
    return f'Sep  1 {time} host app: x\n'


def read(tmp_path, text, grep=(), multiline=False, grep_exclude=(), **options):
    """Read text as syslog; return the lines Logfile yields and the closed
    Logfile."""
    path = tmp_path / 'syslog'
    path.write_text(text)
    config = config_factory(str(path), LogType.SYSLOG, **options)
    config.grep = [re.compile(pattern) for pattern in grep]
    config.grep_exclude = [re.compile(pattern) for pattern in grep_exclude]
    config.multiline = multiline
    with Logfile(config) as logfile:
        lines = list(logfile)
    return lines, logfile


@pytest.mark.parametrize('logtype', [LogType.SYSLOG, LogType.AUDIT, LogType.ACCESS])
def test_config_factory_regex(logtype):
    assert config_factory('x', logtype).regex_pattern.pattern == TimestampRegex[logtype.name].value
    assert config_factory('x', logtype, datetime_regex='(a)').regex_pattern.pattern == '(a)'


def test_config_factory_json():
    assert config_factory('x', LogType.JSON, datetime_key='ts').datetime_key == 'ts'
    with pytest.raises(ValueError):
        config_factory('x', LogType.JSON)


def test_line_without_timestamp_shares_time_window_of_line_before(tmp_path):
    text = at('13:00:00') + at('14:00:00') + 'none\n' + at('15:00:00') + 'none\n' + at('14:30:00')
    lines, _ = read(tmp_path, text, begin=datetime(2026, 9, 1, 13, 30), end=datetime(2026, 9, 1, 14, 45))
    assert [line.lineno for line in lines] == [2, 3, 6]
    assert [line.end_lineno for line in lines] == [2, 3, 6]  # single lines end where they start
    assert (lines[1].timestamp, lines[1].reason) == (None, 'no timestamp')


def test_lines_before_first_timestamp_only_without_time_window(tmp_path):
    lines, _ = read(tmp_path, 'none\n' + at('14:00:00'))
    assert [line.lineno for line in lines] == [1, 2]
    lines, _ = read(tmp_path, 'none\n' + at('14:00:00'), begin=datetime(2026, 1, 1))
    assert [line.lineno for line in lines] == [2]


def test_grep_applies_to_lines_without_timestamp(tmp_path):
    lines, logfile = read(tmp_path, at('14:00:00') + '  at Foo\n  at Bar\n', grep=['Bar'])
    assert [line.lineno for line in lines] == [3]
    assert logfile.unparsed_count == 2  # counted whether they match or not


def test_keeps_only_first_unparsed_lines_for_report_but_yields_all(tmp_path):
    lines, logfile = read(tmp_path, at('14:00:00') + 'none\n' * (MAX_KEPT_UNPARSED + 3))
    assert len(lines) == MAX_KEPT_UNPARSED + 4
    assert logfile.unparsed_count == MAX_KEPT_UNPARSED + 3
    assert len(logfile.unparsed) == MAX_KEPT_UNPARSED


TRACE = at('14:00:00') + 'Traceback:\n  File "x"\n'


def test_multiline_joins_lines_without_timestamp_into_record_of_line_before(tmp_path):
    lines, logfile = read(tmp_path, TRACE + at('15:00:00'), multiline=True)
    assert [(line.lineno, line.raw) for line in lines] == [(1, TRACE), (4, at('15:00:00'))]
    assert logfile.unparsed_count == 0
    assert [line.end_lineno for line in lines] == [3, 4]


def test_grep_exclude_drops_whole_multiline_record(tmp_path):
    text = at('14:00:00') + '  at Foo\n' + at('14:01:00') + '  at Bar\n'
    lines, _ = read(tmp_path, text, multiline=True, grep_exclude=['Foo'])
    assert [line.lineno for line in lines] == [3]


def test_multiline_filters_and_greps_whole_records(tmp_path):
    text = at('13:00:00') + 'Traceback:\n' + TRACE + at('15:00:00')
    lines, _ = read(tmp_path, text, multiline=True, grep=['File'], begin=datetime(2026, 9, 1, 13, 30))
    assert [(line.lineno, line.raw) for line in lines] == [(3, TRACE)]


def test_multiline_lines_before_first_timestamp_are_one_unparsed_record(tmp_path):
    lines, logfile = read(tmp_path, 'a\nb\n' + at('14:00:00'), multiline=True)
    assert [(line.lineno, line.timestamp, line.raw) for line in lines][0] == (1, None, 'a\nb\n')
    assert logfile.unparsed_count == 2


def test_multiline_cuts_record_at_max_chars(tmp_path):
    long = 'x' * (MAX_RECORD_CHARS // 2 - 100) + '\n'  # two fit after the first line, the third not
    lines, logfile = read(tmp_path, at('14:00:00') + long * 3, multiline=True)
    assert [line.lineno for line in lines] == [1, 4]  # line 4 no longer fits
    assert [line.end_lineno for line in lines] == [3, 4]
    assert sum(len(line.raw) for line in lines) == len(at('14:00:00') + long * 3)
    assert lines[1].timestamp is None and 'longer than' in lines[1].reason
    assert logfile.unparsed_count == 1


def test_start_regex_keeps_times_in_continuation_lines_in_the_record(tmp_path):
    # without startregex, the loose syslog regex would start a record at "retry at 14:00:05"
    text = at('14:00:00') + 'Traceback:\n  retry at 14:00:05 failed\n' + at('15:00:00')
    lines, logfile = read(tmp_path, text, start_regex=r'Sep ')  # no --multiline: startregex switches it on
    assert [(line.lineno, line.raw) for line in lines] == [
        (1, text[:-len(at('15:00:00'))]), (4, at('15:00:00'))]
    assert logfile.unparsed_count == 0


def test_start_regex_lines_before_first_start_are_unparsed(tmp_path):
    lines, logfile = read(tmp_path, '  orphan 14:00:00 x\n' + at('14:00:00'), start_regex=r'Sep ')
    assert [(line.lineno, line.timestamp) for line in lines][0] == (1, None)
    assert logfile.unparsed == [(1, 'no start of entry', '  orphan 14:00:00 x\n')]


ENTRY = '--- event\n' + at('14:00:00') + '  detail\n'


def test_start_regex_takes_timestamp_from_later_line_of_entry(tmp_path):
    lines, logfile = read(tmp_path, ENTRY + '--- event\n' + at('15:00:00'), start_regex=r'---',
                          begin=datetime(2026, 9, 1, 14, 30))
    assert [(line.lineno, line.timestamp.hour, line.reason) for line in lines] == [(4, 15, None)]
    assert logfile.unparsed_count == 0


def test_start_regex_entry_without_any_timestamp_is_unparsed(tmp_path):
    lines, logfile = read(tmp_path, '--- event\n  detail\n' + ENTRY, start_regex=r'---')
    assert [(line.lineno, line.timestamp is None) for line in lines] == [(1, True), (3, False)]
    assert logfile.unparsed == [(1, 'no timestamp', '--- event\n')]
    assert logfile.unparsed_count == 2
