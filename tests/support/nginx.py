"""Linhas de log no formato do lab/nginx/nginx.conf, para testes."""

import json
import uuid
from typing import Any


def nginx_line(**overrides: Any) -> bytes:
    data: dict[str, Any] = {
        "time": "2025-12-12T14:03:22+00:00",
        "msec": "1765548202.481",
        "remote_addr": "10.77.0.66",
        "method": "GET",
        "uri": "/",
        "protocol": "HTTP/1.1",
        "status": 200,
        "body_bytes_sent": 512,
        "request_time": 0.004,
        "referer": "",
        "user_agent": "Mozilla/5.0",
        "request_id": uuid.uuid4().hex,
    }
    data.update(overrides)
    return (json.dumps(data) + "\n").encode()
