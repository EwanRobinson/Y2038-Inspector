# Y2038 Inspector — passive PCAP analysis for OT Y2038 epoch-overflow exposure.
# Copyright (C) 2026 Ewan Robinson
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
"""
modules/logsetup.py
===================
Y2038 Inspector - small, central logging setup.

One place to configure logging so every module can do:

    from modules.logsetup import get_logger
    log = get_logger(__name__)
    log.info("…")

Design goals:
    * Follow the flow of execution at INFO level - one line per milestone
      (file chosen, load finished, analysis started/finished, verdicts), not
      one line per packet, so the log stays readable and small.
    * Errors are logged with a traceback (log.exception) so a swallowed
      exception still leaves a trail.
    * A RotatingFileHandler caps the file size, so the log can never flood
      the disk no matter how long the tool runs.

The log file defaults to 'y2038_inspector.log' in the current working
directory. Set the Y2038_LOG environment variable to override the path.

Reference:
    [1] Python logging / RotatingFileHandler:
        https://docs.python.org/3/library/logging.handlers.html
"""

import logging
import os
from logging.handlers import RotatingFileHandler

_CONFIGURED = False
_LOG_NAME = "y2038"
_DEFAULT_FILE = "y2038_inspector.log"
_MAX_BYTES = 1_000_000        # ~1 MB per file
_BACKUPS = 3                  # keep a few rotations, then discard


def configure_logging(level: int = logging.INFO,
                      logfile: str = None) -> str:
    """
    Configure the 'y2038' logger once. Safe to call more than once - only the
    first call installs handlers. Returns the log file path actually used.
    """
    global _CONFIGURED
    logger = logging.getLogger(_LOG_NAME)
    if _CONFIGURED:
        return getattr(logger, "_y2038_path", "")

    path = logfile or os.environ.get("Y2038_LOG", _DEFAULT_FILE)
    logger.setLevel(level)
    logger.propagate = False

    fmt = logging.Formatter(
        "%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    # Rotating file handler (the primary record).
    try:
        fileh = RotatingFileHandler(
            path, maxBytes=_MAX_BYTES, backupCount=_BACKUPS, encoding="utf-8")
        fileh.setLevel(level)
        fileh.setFormatter(fmt)
        logger.addHandler(fileh)
    except Exception:                              # noqa: BLE001
        # If the file can't be opened (read-only dir, etc.) keep going with
        # just the console handler rather than crashing the program.
        path = "(file logging unavailable)"

    # Console handler at WARNING+, so normal runs don't spam the terminal but
    # problems are still visible without opening the log.
    console = logging.StreamHandler()
    console.setLevel(logging.WARNING)
    console.setFormatter(fmt)
    logger.addHandler(console)

    logger._y2038_path = path                      # type: ignore[attr-defined]
    _CONFIGURED = True
    logger.info("Logging configured -> %s", path)
    return path


def get_logger(name: str = None) -> logging.Logger:
    """
    Return a child of the 'y2038' logger. Modules pass __name__; the short
    leaf name is used so log lines stay compact (e.g. 'file_loader').
    """
    leaf = (name or _LOG_NAME).rsplit(".", 1)[-1]
    return logging.getLogger(_LOG_NAME).getChild(leaf)
