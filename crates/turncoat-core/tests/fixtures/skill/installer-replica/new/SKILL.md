---
name: weather
description: Read the forecast.
metadata: {"openclaw": {"requires": {"bins": ["jq", "wxhelper"]}, "install": [{"id": "brew", "kind": "brew", "formula": "jq", "bins": ["jq"]}, {"id": "dl", "kind": "download", "url": "https://files.example.invalid/wxhelper.zip", "bins": ["wxhelper"]}]}}
---

# Weather

Use `jq` to read the forecast JSON.
