"""Error codes sent to the UI. JSON-RPC reserves -32768..-32000; ours are positive."""

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

RUNNING = 1001  # the inferior is running; state can't be read right now
NO_PROCESS = 1002  # no live inferior
TIMEOUT = 1003  # GDB's main thread didn't run the request in time
GDB_ERROR = 1004  # GDB raised gdb.error for some other reason


class BridgeError(Exception):
    def __init__(self, code: int, message: str, data=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data
