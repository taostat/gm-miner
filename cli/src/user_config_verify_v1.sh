# Phala Cloud signed user_config verification v1
if ! python3 - <<'__PHALA_VERIFY_USER_CONFIG__' 2>/dev/null
import base64
import json
import subprocess
import tempfile
from pathlib import Path

source = Path("/dstack/.host-shared/.user-config")
if not source.exists():
    raise SystemExit(0)

keys = {'ucfg-2026-12': '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAJBbbKy7I19G75pmP3HWpuccPGsJMD0HD4kwinlcyc1o=\n-----END PUBLIC KEY-----\n'}
envelope = json.loads(source.read_bytes())["_phala_signature"]
key = keys[envelope["kid"]]
payload = base64.b64decode(envelope["payload"], validate=True)
signature = base64.b64decode(envelope["signature"], validate=True)

with open("/run/log/dstack/runtime_events.log") as events:
    event = next(e for e in map(json.loads, events) if e["event"] == "app-id")
app_id = base64.b64decode(event["payload"], validate=True)
if len(app_id) != 20:
    raise ValueError("invalid measured app id")

with tempfile.TemporaryDirectory(dir="/run") as directory:
    root = Path(directory)
    (root / "key.pem").write_text(key)
    (root / "message").write_bytes(b"phala-cloud:user-config:v1\x00" + app_id + payload)
    (root / "signature").write_bytes(signature)
    subprocess.run([
        "openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
        "-inkey", "key.pem", "-sigfile", "signature", "-in", "message",
    ], cwd=root, check=True, stdout=subprocess.DEVNULL)
source.write_bytes(payload)
__PHALA_VERIFY_USER_CONFIG__
then
    printf '{}' > /dstack/.host-shared/.user-config
    echo "Phala Cloud: user_config verification failed; replaced it with {}" >&2
fi
