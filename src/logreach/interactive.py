"""--check --interactive: ask for the type of files that are not detected
and save the answers in the types file."""

import json
import re
from datetime import datetime, tzinfo
from enum import Enum
from itertools import islice
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from rich.console import Console
from rich.prompt import Confirm, Prompt
from rich.text import Text

from logreach.analyzer import MAX_FIRST_LINE_CHARS, Analyzer
from logreach.exceptions import FILE_ERRORS, LogTypeError, NoTimestamp
from logreach.logfile import DEFAULT_TIMESTAMP_REGEX, Logfile, config_factory, open_text
from logreach.schemas.logfileconfig import LogConfig, LogType
from logreach.schemas.logline import Logline


class Answer(Enum):
    """What ask_and_save_logtype() did with a file."""

    SAVED = 'saved'  # type saved in the types file
    IGNORED = 'ignored'  # path added to the ignore list
    SKIPPED = 'skipped'  # left undetermined


SAMPLE_LINES = 5  # lines of the file shown before asking
PREVIEW_LINES = 3  # parsed lines shown before saving


def ask_timestamp_location(path: str, logtype: LogType, console: Console) -> dict[str, str] | None:
    """Ask how timestamps are found in path: the json key or the regex.

    Returns the types file entry, or None if the answer does not work.
    """
    entry = {'logfile_path': path, 'type': logtype.value}
    if logtype == LogType.JSON:
        try:
            with open_text(path) as logfile:
                record = json.loads(logfile.readline(MAX_FIRST_LINE_CHARS))
        except (json.JSONDecodeError, UnicodeDecodeError):
            console.print('The first line is no JSON object.')
            return None
        if not isinstance(record, dict) or not record:
            console.print('The first line is no JSON object with keys.')
            return None
        entry['datetimekey'] = Prompt.ask('Key of the timestamp', choices=list(record), console=console)
        return entry

    default = DEFAULT_TIMESTAMP_REGEX[logtype].value
    regex = Prompt.ask('Regex whose first group is the timestamp', default=default, console=console)
    try:
        groups = re.compile(regex).groups
    except re.error as e:
        console.print(f'Invalid regex: {e}')
        return None
    if not groups:
        console.print('The regex needs a group (...) around the timestamp.')
        return None
    if regex != default:
        entry['datetimeregex'] = regex
    return entry


def ask_start_regex(console: Console) -> str | None:
    """Ask for the regex of lines that start an entry of several lines; None
    skips it."""
    while True:
        regex: str = Prompt.ask('Regex of lines that start an entry, for entries of several lines '
                                '(empty: none)', default='', console=console)
        if not regex:
            return None
        try:
            re.compile(regex)
            return regex
        except re.error as e:
            console.print(f'Invalid regex: {e}')


def ask_timezone(console: Console) -> str | None:
    """Ask for the timezone of timestamps without one; None keeps
    --timezone."""
    while True:
        name: str = Prompt.ask('Timezone of these timestamps (empty: --timezone)',
                               default='', console=console)
        if not name:
            return None
        try:
            ZoneInfo(name)
            return name
        except (ZoneInfoNotFoundError, ValueError):
            console.print(f'Unknown timezone: {name}')


def ask_and_save_logtype(path: str, error: LogTypeError, analyzer: Analyzer) -> Answer:
    """Show the start of path and ask whether to edit, ignore or skip it; edit
    asks for its type until the answer reads timestamps, then saves it in the
    types file.

    Returns what was done with the file.
    """
    types = analyzer.types
    if types is None:
        raise ValueError('--interactive requires a types file')
    # stderr: stdout keeps only the --check lines; no markup or emoji: log lines and paths show as they are
    console = Console(stderr=True, markup=False, highlight=False, emoji=False)
    console.print(f'\n{error}')
    with open_text(path, errors='replace') as logfile:
        for lineno, line in enumerate(islice(logfile, SAMPLE_LINES), 1):
            console.print(f'  {lineno} | {line.rstrip()}')

    actions = ['edit', 'ignore', 'skip'] if analyzer.ignores.ignores_file else ['edit', 'skip']
    try:
        while True:
            action = Prompt.ask('What to do with this file', choices=actions, default='skip', console=console)
            if action == 'skip':
                return Answer.SKIPPED
            if action == 'ignore':
                analyzer.ignores.add(re.escape(path) + r'\Z')
                return Answer.IGNORED

            entry = ask_entry(path, console)
            if entry and Confirm.ask(Text(f'Save in {types.types_file}?'), default=True, console=console):
                types.add(entry)
                return Answer.SAVED
    except EOFError:  # input closed: leave this file undetermined
        return Answer.SKIPPED


def ask_entry(path: str, console: Console) -> dict[str, str] | None:
    """Ask for the log type of path and how to read it, then show the first
    lines read that way.

    Returns the types file entry, or None if the answer does not read
    timestamps.
    """
    logtype = LogType(Prompt.ask('Log type', choices=[t.value for t in LogType], console=console))
    entry = ask_timestamp_location(path, logtype, console)
    if entry is None:
        return None
    start_regex = ask_start_regex(console)
    if start_regex:
        entry['startregex'] = start_regex
    config = config_factory(path, logtype, datetime_key=entry.get('datetimekey'),
                            datetime_regex=entry.get('datetimeregex'), start_regex=start_regex)
    try:
        lines = preview_lines(config)
    except FILE_ERRORS as e:
        console.print(f'Cannot read {path} as {logtype.value}: {e}')
        return None
    if not lines:
        console.print(f'No line has a timestamp when read as {logtype.value}.')
        return None
    for line in lines:
        console.print(f'  line {line.lineno} -> {line.timestamp.isoformat()}')

    # Logfile attached UTC to every timestamp, so parse again to see the file's own timezone;
    # with startregex, raw is a whole entry and the timestamp can be on any of its lines
    has_own_timezone = timestamp_line_timezone(config, lines[0].raw) is not None
    if not has_own_timezone:
        timezone_name = ask_timezone(console)
        if timezone_name:
            entry['timezone'] = timezone_name
    return entry


def timestamp_line_timezone(config: LogConfig, raw: str) -> tzinfo | None:
    """The file's own timezone: of the first timestamp in raw (one line or a
    whole entry), parsed without Logfile, which attaches UTC."""
    for line in raw.splitlines(keepends=True):
        try:
            timestamp: datetime | None = config.parse_timestamp(line)
        except NoTimestamp:
            continue
        if timestamp is not None:
            return timestamp.tzinfo
    return None


def preview_lines(config: LogConfig) -> list[Logline]:
    """The first PREVIEW_LINES lines of the file that have a timestamp."""
    with Logfile(config) as logfile:
        with_timestamp = (line for line in logfile if line.timestamp is not None)
        return list(islice(with_timestamp, PREVIEW_LINES))
