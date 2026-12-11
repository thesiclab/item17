"""Status adapter for a broker that removes its record on teardown."""
import os
from pathlib import Path


def leaf_absent(directory, name):
    """The caller already opened the trusted parent. A dangling link is present."""
    try:
        os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return True
    return False


def lease_observation(path, open_directory, broker_stopped, read_present):
    """open_directory verifies the parent and its ancestors, returning an owned fd.

    read_present is the authority's usual strict observation (including expiry).
    broker_stopped must independently establish teardown, not infer it from path.
    """
    path = Path(path)
    try:
        fd = open_directory(path.parent)
        try:
            if not leaf_absent(fd, path.name):
                return read_present()
            if not broker_stopped():
                return None
            current = open_directory(path.parent)
            try:
                if (os.path.sameopenfile(fd, current) and leaf_absent(current, path.name)
                        and broker_stopped()):
                    return {'mode': 'locked', 'seconds_left': None, 'valid_for_ms': 5000}
            finally:
                os.close(current)
        finally:
            os.close(fd)
    except OSError:
        pass  # Including ENOENT from opening the parent, not the leaf.
    return None
