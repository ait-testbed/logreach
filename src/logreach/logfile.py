import gzip
import logging
import os
import re
from datetime import datetime, tzinfo
from pathlib import Path
from types import TracebackType
from typing import Self, TextIO

from logreach.exceptions import DateTimeNotFound, LogreachError, NoTimestamp

from .schemas.logfileconfig import JsonLogConfig, LogConfig, LogType, RegexLogConfig, TimestampRegex
from .schemas.logline import Logline

logger = logging.getLogger(__name__)

# lines without timestamp that Logfile keeps for reporting; the rest are only counted
MAX_KEPT_UNPARSED = 5
# characters of a multi-line record kept in memory; the lines after it are yielded as records without
# timestamp
MAX_RECORD_CHARS = 1_000_000

DEFAULT_TIMESTAMP_REGEX = {
    LogType.SYSLOG: TimestampRegex.SYSLOG,
    LogType.AUDIT: TimestampRegex.AUDIT,
    LogType.ACCESS: TimestampRegex.ACCESS,
}


def open_text(path: str | Path, errors: str | None = None) -> TextIO:
    """Open path for reading text, decompressing it if it is gzip (detected by
    its magic bytes, not its name)."""
    with open(path, 'rb') as file:
        is_gzip = file.read(2) == b'\x1f\x8b'
    return gzip.open(path, 'rt', errors=errors) if is_gzip else open(path, 'r', errors=errors)


def is_empty(path: str | Path) -> bool:
    """Has path no text?

    A compressed empty file still has bytes.
    """
    if os.path.getsize(path) == 0:  # also FIFOs and sockets, which open() would block on or fail
        return True
    # errors='replace': a binary file is not empty, detection reports it
    with open_text(path, errors='replace') as file:
        return file.read(1) == ''


def config_factory(logfile_path: str, logtype: LogType, allow_empty_timestamp: bool = True,
                   datetime_key: str | None = None, datetime_regex: str | None = None,
                   begin: datetime | None = None, end: datetime | None = None,
                   dayfirst: bool = False, timezone: tzinfo | None = None,
                   start_regex: str | None = None) -> LogConfig:
    """Build the config that tells Logfile how to read timestamps from a
    logfile.

    For json: the timestamp is read from the field datetime_key, which is
    required (ValueError otherwise).
    For syslog, audit and access: the timestamp is the first group of datetime_regex, or of the type's
    default regex from TimestampRegex if none is given.
    dayfirst reads ambiguous dates like 1/9/2026 as day/month.
    timezone is attached to timestamps without one (None: UTC).
    start_regex: a line matching it starts a record (multiline for this file).
    """
    start_pattern = re.compile(start_regex) if start_regex else None
    if logtype == LogType.JSON:
        if not datetime_key:
            raise ValueError('type json needs a datetimekey for the timestamp')
        return JsonLogConfig(logfile_path=Path(logfile_path), datetime_key=datetime_key,
                             begin=begin, end=end, allow_empty_timestamp=allow_empty_timestamp,
                             dayfirst=dayfirst, timezone=timezone, start_regex=start_pattern)

    regex = datetime_regex or DEFAULT_TIMESTAMP_REGEX[logtype].value
    return RegexLogConfig(logfile_path=Path(logfile_path), regex_pattern=re.compile(regex),
                          begin=begin, end=end, allow_empty_timestamp=allow_empty_timestamp,
                          dayfirst=dayfirst, timezone=timezone, start_regex=start_pattern)


class Logfile:
    """Reads the lines of a logfile that are in the config's time window.

    The file is opened by `with Logfile(...)` (or open()) and closed on
    leaving the block (or close()), not when the object is created.
    """

    def __init__(self, config: LogConfig):
        self.config: LogConfig = config
        self.filehandle: TextIO | None = None
        self.lineno: int = 0
        # of the last line with timestamp: lines without one after it share its place in the time window
        self.last_timestamp: datetime | None = None
        # lines skipped because they have no timestamp: the first few as (lineno, reason, line), and a count
        self.unparsed: list[tuple[int, str, str]] = []
        self.unparsed_count: int = 0
        # multiline: the record being read, its lines and their length in characters
        self._record: Logline | None = None
        self._record_lines: list[str] = []
        self._record_chars: int = 0
        # the record is an entry whose start line has no timestamp: its other lines may hold one
        self._search_later_lines: bool = False

    def __enter__(self) -> Self:
        self.open()
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc_value: BaseException | None,
                 traceback: TracebackType | None) -> None:
        self.close()

    def __iter__(self) -> Self:
        return self

    def __next__(self) -> Logline:
        """Return the next line inside the time window that matches the
        config's grep.

        A line without timestamp is returned too, with timestamp None
        and the reason, and recorded in unparsed. It belongs to the last
        line with timestamp before it (e.g. a stack trace), so it is in
        the time window if that line is.
        """
        if not self.filehandle:
            raise LogreachError('Logfile is not open for reading')
        if self.config.multiline or self.config.start_regex:
            return self._next_record()
        for line in self.filehandle:
            self.lineno += 1
            timestamp, reason = self._parse_timestamp(line)
            if timestamp is not None:
                self.last_timestamp = timestamp
            else:
                self._add_unparsed(line, reason)
            if self.config.in_range(self.last_timestamp) and self.config.matches(line):
                return Logline(timestamp=timestamp, raw=line, lineno=self.lineno,
                               filename=str(self.config.logfile_path), end_lineno=self.lineno,
                               reason=reason)
        raise StopIteration

    def _next_record(self) -> Logline:
        """Multiline: return the next record in the time window that matches
        the grep: a line with timestamp and the lines without one after it
        become one entry.

        With the config's start_regex, a line matching it starts an entry
        instead. The entry is then checked for the first timestamp
        on any of its lines.

        Lines after a record reaches MAX_RECORD_CHARS count as unparsed.
        """
        assert self.filehandle
        for line in self.filehandle:
            self.lineno += 1
            starts, timestamp, reason = self._parse_line(line)
            if not starts and self._record is not None:
                if self._record_chars + len(line) <= MAX_RECORD_CHARS:
                    self._append_to_record(line)
                    continue
                # the record is full: this line starts a new record, without timestamp
                reason = f'record longer than {MAX_RECORD_CHARS} characters, rest of it'
            done = self._start_record(line, timestamp, reason,
                                      search_later_lines=starts and timestamp is None)
            if done:
                return done
        done = self._take_record()
        if done:
            return done
        raise StopIteration

    def _parse_line(self, line: str) -> tuple[bool, datetime | None, str | None]:
        """Does line start a new record? Also return its timestamp, or None and
        the reason it has none.

        With the config's start_regex, a line matching it starts a
        record, and only such lines are parsed here; the other lines of
        an entry are searched for a timestamp in _take_record, if its
        first line has none. Without start_regex, a line with a
        timestamp starts a record.
        """
        start_regex = self.config.start_regex
        if start_regex:
            if not start_regex.match(line):
                return False, None, 'no start of entry'
            timestamp, reason = self._parse_timestamp(line)
            return True, timestamp, reason
        timestamp, reason = self._parse_timestamp(line)
        return timestamp is not None, timestamp, reason

    def _append_to_record(self, line: str) -> None:
        """Add a line that does not start a record to the record being read."""
        assert self._record is not None
        self._record_lines.append(line)
        self._record_chars += len(line)

    def _start_record(self, line: str, timestamp: datetime | None, reason: str | None,
                      search_later_lines: bool = False) -> Logline | None:
        """End the record being read and start a new one with line; return the
        ended record if it is in the time window and matches the grep.

        search_later_lines: line starts an entry but has no timestamp, so the
        record's other lines are searched for one once the record has ended.
        """
        # before last_timestamp moves on: the ended record is checked against its own timestamp
        done = self._take_record()
        if timestamp is not None:
            self.last_timestamp = timestamp
        self._record = Logline(timestamp=timestamp, raw='', lineno=self.lineno,
                               filename=str(self.config.logfile_path), reason=reason)
        self._record_lines, self._record_chars = [line], len(line)
        self._search_later_lines = search_later_lines
        return done

    def _take_record(self) -> Logline | None:
        """End the record being read (can be multiline); return it if it is in
        the time window and matches the grep."""
        record, self._record = self._record, None
        if record is None:
            return None
        lines = self._record_lines
        self._record_lines, self._record_chars = [], 0
        record.raw = ''.join(lines)
        record.end_lineno = record.lineno + len(lines) - 1

        if self._search_later_lines:
            record.timestamp = self._first_timestamp(lines[1:])
            if record.timestamp is not None:
                record.reason = None
                self.last_timestamp = record.timestamp

        if record.timestamp is None:  # the whole record has no timestamp, so each line counts
            self._add_unparsed(lines[0], record.reason, record.lineno)
            self.unparsed_count += len(lines) - 1
        if self.config.in_range(self.last_timestamp) and self.config.matches(record.raw):
            return record
        return None

    def _first_timestamp(self, lines: list[str]) -> datetime | None:
        """The timestamp of the first of lines that has one, or None."""
        # shortcut: body lines are parsed like start lines, so a bare time in them (e.g. "retry in 00:00:30")
        # becomes the entry's timestamp with today's date, and with a loose custom datetime_regex a "1.5" can
        # switch the config to Unix epochs for the rest of the file; upgrade to accepting only lines with a
        # date if entries put text before their timestamp line
        for line in lines:
            timestamp, _ = self._parse_timestamp(line)
            if timestamp is not None:
                return timestamp
        return None

    def open(self) -> None:
        if not self.filehandle:
            self.filehandle = open_text(self.config.logfile_path)

    def close(self) -> None:
        if self.filehandle:
            self.filehandle.close()
            self.filehandle = None
            self.lineno = 0
            self.last_timestamp = None
            self._record, self._record_lines, self._record_chars = None, [], 0
        else:
            logger.warning("Won't close the file since it is not open")

    def _parse_timestamp(self, line: str) -> tuple[datetime | None, str | None]:
        """Return the timestamp of line, with the config's timezone attached if
        it has none, and None as reason; or (None, why) for a line without
        timestamp."""
        try:
            timestamp = self.config.parse_timestamp(line)
        except NoTimestamp as e:
            return None, str(e)
        if timestamp is None:
            return None, 'no timestamp'
        return self.config.with_timezone(timestamp), None

    def _add_unparsed(self, line: str, reason: str | None, lineno: int | None = None) -> None:
        """Record a line without timestamp in unparsed, or raise
        DateTimeNotFound if empty timestamps are not allowed.

        lineno: of line, if it is not the line just read.
        """
        if lineno is None:
            lineno = self.lineno
        if not self.config.allow_empty_timestamp:
            raise DateTimeNotFound(f'line {lineno}: {reason}')
        self.unparsed_count += 1
        if len(self.unparsed) < MAX_KEPT_UNPARSED:
            self.unparsed.append((lineno, reason or 'no timestamp', line))
