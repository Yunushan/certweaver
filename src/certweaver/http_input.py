"""Read HTTP data under a shared response size and monotonic time limit."""

import io
import time


def time_left(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    return remaining


class BoundedHttpInput(io.RawIOBase):
    def __init__(self, connection, deadline, wire_limit):
        super().__init__()
        self.connection = connection
        self.deadline = deadline
        self.remaining = wire_limit

    def readable(self):
        return True

    def readinto(self, buffer):
        remaining = time_left(self.deadline)
        if self.remaining <= 0:
            raise TimeoutError("HTTP response exceeds wire limit")
        self.connection.settimeout(remaining)
        count = self.connection.recv_into(buffer, min(len(buffer), self.remaining))
        self.remaining -= count
        return count

    def makefile(self, mode):
        return io.BufferedReader(self)
