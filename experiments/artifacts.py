"""Path references and JSON records for verification experiments."""
from datetime import datetime, timezone
import json
from pathlib import Path


def reference(path):
    if isinstance(path, dict):
        path = path['path']
    return {'path': str(Path(path).resolve())}


def read_checked(source):
    path = source['path'] if isinstance(source, dict) else source
    return json.loads(Path(path).read_text(encoding='utf-8'))


def write_once(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8') as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write('\n')
    return reference(path)


def utc():
    return datetime.now(timezone.utc).isoformat()
