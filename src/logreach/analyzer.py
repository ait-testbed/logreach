import json
import logging
import os
import re
from datetime import datetime, tzinfo
from typing import Any, Iterable
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from logreach.exceptions import DateTimeNotFound, LogreachError, LogTypeError
from logreach.logfile import Logfile, config_factory, is_empty, open_text
from logreach.schemas.logfileconfig import LogConfig, LogType

logger = logging.getLogger(__name__)

# keys that json detection looks for, in this order
JSON_TIMESTAMP_KEYS = ('timestamp', '@timestamp', 'time', 'start-datetime', 'ts')
# specific formats first: the loose syslog regex would match many other formats too
DETECTION_ORDER = (LogType.JSON, LogType.AUDIT, LogType.ACCESS, LogType.SYSLOG)
DEFAULT_TYPES_FILE = 'logtypes.json'
DEFAULT_IGNORES_FILE = 'ignore_list.txt'
# characters of the first line parsed as JSON: a file that is one huge line (e.g. a JSON array export)
# would else be loaded whole; a longer line is cut off, is no valid JSON and so no json type
MAX_FIRST_LINE_CHARS = 1_000_000


def json_timestamp_key(path: str) -> str | None:
    """Return the first known timestamp key in the file's first line."""
    with open_text(path) as logfile:
        record = json.loads(logfile.readline(MAX_FIRST_LINE_CHARS))
    if not isinstance(record, dict):
        return None
    return next((key for key in JSON_TIMESTAMP_KEYS if key in record), None)


def create_if_missing(path: str) -> None:
    """Create an empty file at path unless it exists or path is empty."""
    if path and not os.path.exists(path):
        with open(path, 'w'):
            pass


def append_line(path: str, line: str) -> None:
    """Append line to the file at path, after a newline if the file does not
    end with one; existing lines stay as they are."""
    with open(path, 'a+') as file:
        file.seek(0)
        text = file.read()
        if text and not text.endswith('\n'):  # finish the last line first
            file.write('\n')
        file.write(line + '\n')


class IgnoreList:
    def __init__(self, ignores_file: str = '', extensions: Iterable[str] = ()):
        self.ignores_file = ignores_file
        # (compiled regex, where it comes from for ignore_reason())
        self.patterns: list[tuple[re.Pattern[str], str]] = []
        if ignores_file:
            self.compile_regex()
        self.add_extensions(extensions)

    def compile_regex(self) -> None:
        """Compile one regex per line, skipping blank lines and # comments."""
        with open(self.ignores_file, 'r') as list_file:
            for line in list_file:
                pattern = line.strip()
                if not pattern or pattern.startswith('#'):
                    continue
                self.patterns.append((re.compile(pattern), f'{self.ignores_file} pattern {pattern}'))

    def add(self, pattern: str) -> None:
        """Ignore paths that match the regex pattern from now on, and save it
        in the ignores file."""
        compiled = re.compile(pattern)
        append_line(self.ignores_file, pattern)
        self.patterns.append((compiled, f'{self.ignores_file} pattern {pattern}'))

    def add_extensions(self, extensions: Iterable[str]) -> None:
        """Ignore paths ending in one of extensions, e.g. '.gz' or 'gz'."""
        for extension in extensions:
            if not extension.startswith('.'):
                extension = '.' + extension
            self.patterns.append((re.compile(re.escape(extension) + r'\Z'), f'extension {extension}'))

    def ignore_reason(self, path: str) -> str | None:
        """Name the first pattern that matches path, e.g. 'extension .gz', or
        None if path is not ignored."""
        for pattern, source in self.patterns:
            if pattern.search(path):
                return source
        return None


class KnownLogfilePaths:
    def __init__(self, types_file: str = DEFAULT_TYPES_FILE):
        self.types_file = types_file
        self.data: dict[str, dict[str, Any]] = {}
        self._read_file()

    def _read_file(self) -> None:
        """Read one entry per line; blank lines are skipped, broken ones raise
        LogreachError, so a bad entry stops the run before reading."""
        with open(self.types_file, 'r') as list_file:
            for lineno, line in enumerate(list_file, 1):
                if not line.strip():
                    continue
                try:
                    item = json.loads(line)
                    self.data[item['logfile_path']] = item
                except (json.JSONDecodeError, TypeError, KeyError):
                    raise LogreachError(f'{self.types_file}:{lineno}: no JSON object with "logfile_path": '
                                        f'{line.strip()}')
                try:
                    self.config_for(item['logfile_path'])
                except (ValueError, re.error, LogreachError) as e:
                    raise LogreachError(f'{self.types_file}:{lineno}: {e}')

    def __contains__(self, path: str) -> bool:
        return path in self.data

    def add(self, entry: dict[str, Any]) -> None:
        """Save entry in the types file; it replaces an entry for the same path
        from now on."""
        append_line(self.types_file, json.dumps(entry))
        self.data[entry['logfile_path']] = entry

    def config_for(self, path: str, allow_empty_timestamp: bool = True, begin: datetime | None = None,
                   end: datetime | None = None, dayfirst: bool = False,
                   timezone: tzinfo | None = None) -> LogConfig:
        """Build the config stored for path in the types file.

        The entry's settings combine with the arguments (e.g. --timezone and
        --dayfirst). What has precedence works like this:
        - timezone: the entry's wins; without one, the argument is used.
        - dayfirst: on if the entry or the argument says so. "dayfirst":
          false in the entry does not switch --dayfirst off.
        """
        entry = self.data[path]
        if 'timezone' in entry:
            try:
                timezone = ZoneInfo(entry['timezone'])
            except (ZoneInfoNotFoundError, ValueError):
                raise LogreachError(f'unknown timezone {entry["timezone"]!r}')
        return config_factory(path, LogType(entry['type']), allow_empty_timestamp=allow_empty_timestamp,
                              datetime_key=entry.get('datetimekey'),
                              datetime_regex=entry.get('datetimeregex'),
                              begin=begin, end=end, dayfirst=entry.get('dayfirst', False) or dayfirst,
                              timezone=timezone, start_regex=entry.get('startregex'))


class Analyzer:
    def __init__(self, types_file: str = DEFAULT_TYPES_FILE, ignores_file: str = DEFAULT_IGNORES_FILE,
                 auto_create: bool = True, ignored_extensions: Iterable[str] = ()):
        if auto_create:
            create_if_missing(types_file)
            create_if_missing(ignores_file)
        self._types = KnownLogfilePaths(types_file) if types_file else None
        self._ignores = IgnoreList(ignores_file, ignored_extensions)

    @property
    def ignores(self) -> IgnoreList:
        return self._ignores

    @property
    def types(self) -> KnownLogfilePaths | None:
        return self._types

    def _try_logtype(self, path: str, logtype: LogType, allow_empty_timestamp: bool = True) -> str | None:
        """Can this file be read as logtype?

        If yes return the JSON timestamp key (None for other types), if
        no raise LogTypeError.
        """
        try:
            datetime_key = None
            if logtype == LogType.JSON:
                datetime_key = json_timestamp_key(path)
                if datetime_key is None:
                    raise LogTypeError(f'No known timestamp key in {path}')
            config = config_factory(path, logtype, datetime_key=datetime_key,
                                    allow_empty_timestamp=allow_empty_timestamp)
            # get back first line that parses as logtype
            with Logfile(config) as lf:
                first_line = next((line for line in lf if line.timestamp is not None), None)
        except UnicodeDecodeError:
            raise LogTypeError(f'Unsupported filetype: {path}')
        except json.decoder.JSONDecodeError:
            raise LogTypeError(f'Not a valid json file: {path}')

        if first_line is None:
            raise LogTypeError(f'No line in {path} parses as {logtype.value}')
        return datetime_key

    def detect_config(self, path: str, allow_empty_timestamp: bool = True, begin: datetime | None = None,
                      end: datetime | None = None, dayfirst: bool = False,
                      timezone: tzinfo | None = None) -> LogConfig:
        """Return the config from the types file, or of the first log type in
        DETECTION_ORDER that can read the file, with the time window and
        timestamp settings.

        If none work or the file is empty, raise LogTypeError.
        """
        if self._types and path in self._types:
            logger.debug('%s: type from %s', path, self._types.types_file)
            return self._types.config_for(path, allow_empty_timestamp, begin=begin, end=end,
                                          dayfirst=dayfirst, timezone=timezone)
        if is_empty(path):
            raise LogTypeError(f'{path} is empty')

        for logtype in DETECTION_ORDER:
            try:
                # without the time window: a file with no line inside it still has a type
                datetime_key = self._try_logtype(path, logtype, allow_empty_timestamp=allow_empty_timestamp)
            except (LogTypeError, DateTimeNotFound) as e:
                logger.debug('%s: not %s: %s', path, logtype.value, e)
                continue  # try matching the next LogType
            logger.debug('%s: detected as %s', path, logtype.value)
            return config_factory(path, logtype, allow_empty_timestamp=allow_empty_timestamp,
                                  datetime_key=datetime_key, begin=begin, end=end, dayfirst=dayfirst,
                                  timezone=timezone)
        raise LogTypeError(f'Unable to determine logtype for: {path}')
